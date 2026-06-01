from __future__ import annotations

import ipaddress
import json
import logging
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

import httpx

from .ml_model import HybridMLModel


logger = logging.getLogger(__name__)


AUTH_PORTS = {21, 22, 23, 25, 110, 143, 445, 3389}
PRIVATE_GEO = {
    "country": "Private Network",
    "city": "Internal Segment",
    "latitude": 20.5937,
    "longitude": 78.9629,
}


@dataclass(slots=True)
class DetectionResult:
    packet: dict[str, Any]
    alert: dict[str, Any] | None
    malicious: bool
    severity: str
    attack_family: str
    attack_type: str


class GeoLocator:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self.client = httpx.Client(timeout=1.5)

    @lru_cache(maxsize=512)
    def lookup(self, ip_address: str) -> dict[str, Any]:
        try:
            ip_obj = ipaddress.ip_address(ip_address)
        except ValueError:
            return {"country": "Unknown", "city": "Unknown", "latitude": 0.0, "longitude": 0.0}

        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return PRIVATE_GEO

        if not self.enabled:
            return {"country": "Unknown", "city": "Unknown", "latitude": 0.0, "longitude": 0.0}

        try:
            response = self.client.get(f"https://ipapi.co/{ip_address}/json/")
            payload = response.json()
            return {
                "country": payload.get("country_name", "Unknown"),
                "city": payload.get("city", "Unknown"),
                "latitude": float(payload.get("latitude") or 0.0),
                "longitude": float(payload.get("longitude") or 0.0),
            }
        except Exception:
            logger.debug("GeoIP lookup failed for %s", ip_address, exc_info=True)
            return {"country": "Unknown", "city": "Unknown", "latitude": 0.0, "longitude": 0.0}


class DetectionEngine:
    def __init__(self, ml_model: HybridMLModel, geo_locator: GeoLocator) -> None:
        self.ml_model = ml_model
        self.geo_locator = geo_locator
        self.source_events: defaultdict[str, deque[datetime]] = defaultdict(deque)
        self.syn_events: defaultdict[str, deque[datetime]] = defaultdict(deque)
        self.target_syn_events: defaultdict[str, deque[datetime]] = defaultdict(deque)
        self.icmp_events: defaultdict[str, deque[datetime]] = defaultdict(deque)
        self.auth_events: defaultdict[str, deque[datetime]] = defaultdict(deque)
        self.port_activity: defaultdict[str, deque[tuple[datetime, int]]] = defaultdict(deque)
        self.arp_claims: defaultdict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
        self.recent_alerts: deque[dict[str, Any]] = deque(maxlen=100)

    def analyze(self, packet: dict[str, Any]) -> DetectionResult:
        timestamp = packet.get("timestamp") or datetime.now(UTC)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        packet["timestamp"] = timestamp

        src_ip = packet.get("src_ip", "0.0.0.0")
        dst_ip = packet.get("dst_ip", "0.0.0.0")
        protocol = str(packet.get("protocol", "OTHER")).upper()
        dst_port = int(packet.get("dst_port") or 0)
        tcp_flags = str(packet.get("tcp_flags", "")).upper()
        src_mac = str(packet.get("src_mac", ""))

        self._register_event(self.source_events[src_ip], timestamp, timedelta(seconds=30))
        flow_volume = len(self.source_events[src_ip])
        syn_rate = 0
        target_syn_rate = 0
        icmp_rate = 0
        auth_rate = 0
        unique_ports = 0

        if protocol == "TCP":
            if "S" in tcp_flags and "A" not in tcp_flags:
                self._register_event(self.syn_events[src_ip], timestamp, timedelta(seconds=10))
                self._register_event(self.target_syn_events[f"{dst_ip}:{dst_port}"], timestamp, timedelta(seconds=10))
            syn_rate = len(self.syn_events[src_ip])
            target_syn_rate = len(self.target_syn_events[f"{dst_ip}:{dst_port}"])
            self._register_port_activity(src_ip, timestamp, dst_port)
            unique_ports = len({port for _, port in self.port_activity[src_ip]})
            if dst_port in AUTH_PORTS:
                self._register_event(self.auth_events[src_ip], timestamp, timedelta(seconds=60))
                auth_rate = len(self.auth_events[src_ip])
        elif protocol == "ICMP":
            self._register_event(self.icmp_events[src_ip], timestamp, timedelta(seconds=10))
            icmp_rate = len(self.icmp_events[src_ip])
        elif protocol == "ARP" and src_mac:
            self._register_arp_claim(packet.get("arp_claim_ip", src_ip), timestamp, src_mac)

        syn_rate = len(self.syn_events[src_ip])
        target_syn_rate = len(self.target_syn_events[f"{dst_ip}:{dst_port}"])
        icmp_rate = len(self.icmp_events[src_ip])
        auth_rate = len(self.auth_events[src_ip])
        unique_ports = len({port for _, port in self.port_activity[src_ip]})

        packet.update(
            {
                "syn_rate_10s": syn_rate,
                "syn_target_rate_10s": target_syn_rate,
                "icmp_rate_10s": icmp_rate,
                "unique_dst_ports_30s": unique_ports,
                "auth_attempt_rate_60s": auth_rate,
                "flow_volume_30s": flow_volume,
                "payload_ratio": round(float(packet.get("payload_size", 0)) / max(int(packet.get("packet_size", 1)), 1), 4),
                "private_src": int(self._is_private(src_ip)),
                "private_dst": int(self._is_private(dst_ip)),
                "is_tcp": int(protocol == "TCP"),
                "is_udp": int(protocol == "UDP"),
                "is_icmp": int(protocol == "ICMP"),
                "syn_flag": int("S" in tcp_flags),
                "ack_flag": int("A" in tcp_flags),
                "rst_flag": int("R" in tcp_flags),
                "fin_flag": int("F" in tcp_flags),
            }
        )

        geo = packet.get("geo") or self.geo_locator.lookup(src_ip)
        packet["geo_country"] = geo.get("country", "Unknown")
        packet["geo_city"] = geo.get("city", "Unknown")
        packet["geo_lat"] = float(geo.get("latitude") or 0.0)
        packet["geo_lon"] = float(geo.get("longitude") or 0.0)

        signature_hits = self._signature_checks(packet)
        ml_prediction = self.ml_model.predict(packet)

        attack_family = "Normal"
        attack_type = "normal"
        severity = "low"
        malicious = False
        description = "Traffic profile is within established baseline."

        if signature_hits:
            top_hit = max(signature_hits, key=lambda hit: hit["score"])
            attack_family = top_hit["attack_family"]
            attack_type = top_hit["attack_type"]
            severity = top_hit["severity"]
            description = top_hit["description"]
            malicious = True
        elif (ml_prediction.family != "Normal" and ml_prediction.confidence >= 0.84) or ml_prediction.anomaly_score >= 0.9:
            attack_family = ml_prediction.family
            attack_type = self._family_to_attack_type(ml_prediction.family, protocol, dst_port)
            severity = self._derive_ml_severity(ml_prediction)
            description = f"Anomalous traffic deviated from the learned enterprise baseline ({ml_prediction.family})."
            malicious = True

        confidence = max(ml_prediction.confidence, ml_prediction.anomaly_score if malicious else 0.18)
        packet["attack_family"] = attack_family
        packet["attack_type"] = attack_type
        packet["severity"] = severity
        packet["is_malicious"] = malicious
        packet["anomaly_score"] = float(ml_prediction.anomaly_score)
        packet["confidence"] = float(round(confidence, 4))
        packet["summary"] = f"{protocol} {src_ip}:{packet.get('src_port', 0)} -> {dst_ip}:{dst_port} classified as {attack_type}."
        packet["signature_hits"] = signature_hits

        alert = None
        if malicious:
            alert = {
                "severity": severity,
                "title": f"{attack_type.replace('_', ' ').title()} detected",
                "description": description,
                "attack_family": attack_family,
                "attack_type": attack_type,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "confidence": float(round(confidence, 4)),
                "metadata_json": json.dumps(
                    {
                        "signature_hits": signature_hits,
                        "ml_family": ml_prediction.family,
                        "anomaly_score": ml_prediction.anomaly_score,
                        "geo": geo,
                    }
                ),
            }
            self.recent_alerts.appendleft(alert)

        return DetectionResult(
            packet=packet,
            alert=alert,
            malicious=malicious,
            severity=severity,
            attack_family=attack_family,
            attack_type=attack_type,
        )

    def _register_event(self, event_queue: deque[datetime], now: datetime, window: timedelta) -> None:
        event_queue.append(now)
        self._trim(event_queue, now, window)

    def _register_port_activity(self, source_ip: str, now: datetime, dst_port: int) -> None:
        queue = self.port_activity[source_ip]
        queue.append((now, dst_port))
        while queue and now - queue[0][0] > timedelta(seconds=30):
            queue.popleft()

    def _register_arp_claim(self, claim_ip: str, now: datetime, src_mac: str) -> None:
        queue = self.arp_claims[claim_ip]
        queue.append((now, src_mac))
        while queue and now - queue[0][0] > timedelta(seconds=60):
            queue.popleft()

    def _trim(self, event_queue: deque[datetime], now: datetime, window: timedelta) -> None:
        while event_queue and now - event_queue[0] > window:
            event_queue.popleft()

    def _signature_checks(self, packet: dict[str, Any]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        src_ip = packet.get("src_ip", "0.0.0.0")
        syn_rate = int(packet.get("syn_rate_10s", 0))
        target_syn_rate = int(packet.get("syn_target_rate_10s", 0))
        icmp_rate = int(packet.get("icmp_rate_10s", 0))
        unique_ports = int(packet.get("unique_dst_ports_30s", 0))
        auth_rate = int(packet.get("auth_attempt_rate_60s", 0))

        if syn_rate >= 25 or target_syn_rate >= 25:
            hits.append(
                {
                    "attack_family": "DoS/DDoS",
                    "attack_type": "syn_flood",
                    "severity": "critical" if syn_rate >= 70 or target_syn_rate >= 80 else "high",
                    "score": max(syn_rate, target_syn_rate),
                    "description": (
                        f"SYN flood profile observed toward {packet.get('dst_ip')}:{packet.get('dst_port')} "
                        f"with source rate {syn_rate} and aggregate target rate {target_syn_rate} in 10 seconds."
                    ),
                }
            )
        if icmp_rate >= 55:
            hits.append(
                {
                    "attack_family": "DoS/DDoS",
                    "attack_type": "icmp_flood",
                    "severity": "high",
                    "score": icmp_rate,
                    "description": f"ICMP flood threshold exceeded from {src_ip} with {icmp_rate} echo requests in 10 seconds.",
                }
            )
        if unique_ports >= 18:
            hits.append(
                {
                    "attack_family": "Probe",
                    "attack_type": "port_scan",
                    "severity": "high",
                    "score": unique_ports,
                    "description": f"Horizontal or vertical scan behavior detected from {src_ip} across {unique_ports} destination ports.",
                }
            )
        if auth_rate >= 15:
            hits.append(
                {
                    "attack_family": "R2L",
                    "attack_type": "brute_force",
                    "severity": "critical" if auth_rate >= 30 else "high",
                    "score": auth_rate,
                    "description": f"Repeated authentication attempts indicate brute-force activity from {src_ip}.",
                }
            )

        if packet.get("protocol") == "ARP":
            arp_claim_ip = packet.get("arp_claim_ip", src_ip)
            macs = {mac for _, mac in self.arp_claims.get(arp_claim_ip, [])}
            if len(macs) > 1:
                hits.append(
                    {
                        "attack_family": "U2R",
                        "attack_type": "mitm_arp_spoof",
                        "severity": "critical",
                        "score": len(macs) * 10,
                        "description": f"ARP spoof pattern detected for {arp_claim_ip}; multiple MAC addresses claimed the same IP.",
                    }
                )
        return hits

    def _family_to_attack_type(self, family: str, protocol: str, dst_port: int) -> str:
        mapping = {
            "DoS/DDoS": "adaptive_flood",
            "Probe": "reconnaissance",
            "R2L": "credential_attack",
            "U2R": "privilege_abuse",
        }
        if family == "R2L" and dst_port in AUTH_PORTS:
            return "brute_force"
        if family == "Probe" and protocol == "TCP":
            return "port_scan"
        return mapping.get(family, "behavioral_anomaly")

    def _derive_ml_severity(self, prediction: Any) -> str:
        if prediction.family in {"DoS/DDoS", "U2R"} and prediction.confidence >= 0.8:
            return "high"
        if prediction.anomaly_score >= 0.86:
            return "high"
        if prediction.confidence >= 0.65:
            return "medium"
        return "low"

    def _is_private(self, address: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(address)
            return bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved)
        except ValueError:
            return False
