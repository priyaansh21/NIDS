from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from collections import Counter, deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from sqlalchemy import desc

from .config import settings
from .database import Alert, AttackHistory, PacketLog, SessionLocal
from .detection_engine import DetectionEngine
from .packet_sniffer import PacketSnifferService


logger = logging.getLogger(__name__)


class WebSocketManager:
    def __init__(self) -> None:
        self.connections: set[Any] = set()

    async def connect(self, websocket: Any) -> None:
        await websocket.accept()
        self.connections.add(websocket)

    def disconnect(self, websocket: Any) -> None:
        self.connections.discard(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        stale = []
        for connection in self.connections:
            try:
                await connection.send_json(message)
            except Exception:
                stale.append(connection)
        for connection in stale:
            self.disconnect(connection)

    @property
    def connection_count(self) -> int:
        return len(self.connections)


class NIDSController:
    def __init__(self, detection_engine: DetectionEngine) -> None:
        self.detection_engine = detection_engine
        self.recent_packets: deque[dict[str, Any]] = deque(maxlen=600)
        self.recent_alerts: deque[dict[str, Any]] = deque(maxlen=250)
        self.manager = WebSocketManager()
        self.capture_service = PacketSnifferService(self.process_packet)
        self.loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop

    def get_capture_state(self) -> dict[str, Any]:
        state = self.capture_service.state
        return {
            "running": state.running,
            "mode": state.mode,
            "scenario": state.scenario,
            "interface": state.interface,
            "started_at": state.started_at,
            "message": state.message,
        }

    def start_capture(self, mode: str, scenario: str, interface: str | None) -> dict[str, Any]:
        state = self.capture_service.start(mode=mode, scenario=scenario, interface=interface)
        return self.get_capture_state()

    def stop_capture(self) -> dict[str, Any]:
        self.capture_service.stop()
        return self.get_capture_state()

    def replay_attack(self, profile: str) -> dict[str, Any]:
        self.capture_service.replay_attack(profile)
        return {"queued": True, "profile": profile}

    def process_packet(self, packet: dict[str, Any]) -> None:
        result = self.detection_engine.analyze(packet)
        packet_row_id: int | None = None
        alert_id: int | None = None

        with SessionLocal() as session:
            packet_row = PacketLog(
                timestamp=result.packet["timestamp"].replace(tzinfo=None),
                src_ip=result.packet.get("src_ip", "0.0.0.0"),
                dst_ip=result.packet.get("dst_ip", "0.0.0.0"),
                src_port=int(result.packet.get("src_port") or 0),
                dst_port=int(result.packet.get("dst_port") or 0),
                protocol=str(result.packet.get("protocol", "OTHER")),
                tcp_flags=str(result.packet.get("tcp_flags", "")),
                packet_size=int(result.packet.get("packet_size") or 0),
                ttl=int(result.packet.get("ttl") or 0),
                payload_size=int(result.packet.get("payload_size") or 0),
                attack_family=result.attack_family,
                attack_type=result.attack_type,
                severity=result.severity,
                is_malicious=result.malicious,
                anomaly_score=float(result.packet.get("anomaly_score") or 0.0),
                confidence=float(result.packet.get("confidence") or 0.0),
                geo_country=str(result.packet.get("geo_country", "Unknown")),
                geo_city=str(result.packet.get("geo_city", "Unknown")),
                geo_lat=float(result.packet.get("geo_lat") or 0.0),
                geo_lon=float(result.packet.get("geo_lon") or 0.0),
                summary=str(result.packet.get("summary", "")),
                metadata_json=json.dumps(
                    {
                        "signature_hits": result.packet.get("signature_hits", []),
                        "src_mac": result.packet.get("src_mac", ""),
                        "dst_mac": result.packet.get("dst_mac", ""),
                    }
                ),
            )
            session.add(packet_row)
            session.flush()
            packet_row_id = packet_row.id

            if result.alert:
                alert_row = Alert(
                    created_at=result.packet["timestamp"].replace(tzinfo=None),
                    severity=result.alert["severity"],
                    title=result.alert["title"],
                    description=result.alert["description"],
                    attack_family=result.alert["attack_family"],
                    attack_type=result.alert["attack_type"],
                    src_ip=result.alert["src_ip"],
                    dst_ip=result.alert["dst_ip"],
                    protocol=result.alert["protocol"],
                    confidence=result.alert["confidence"],
                    status="open",
                    metadata_json=result.alert["metadata_json"],
                )
                session.add(alert_row)
                session.flush()
                alert_id = alert_row.id
                self._upsert_attack_history(session, result)
                logger.warning(
                    "[%s] %s %s -> %s (%s)",
                    result.severity.upper(),
                    result.attack_type,
                    result.packet.get("src_ip"),
                    result.packet.get("dst_ip"),
                    result.packet.get("protocol"),
                )

            session.commit()

        packet_event = self._serialize_packet(result.packet, packet_row_id, result.malicious)
        self.recent_packets.appendleft(packet_event)
        alert_event = None
        if result.alert:
            alert_event = {
                "id": alert_id,
                "created_at": result.packet["timestamp"].isoformat(),
                **result.alert,
            }
            self.recent_alerts.appendleft(alert_event)

        payload = {
            "type": "stream_update",
            "packet": packet_event,
            "alert": alert_event,
            "metrics": self.get_runtime_metrics(),
        }
        self._emit(payload)

    def _upsert_attack_history(self, session: Any, result: Any) -> None:
        existing = (
            session.query(AttackHistory)
            .filter(
                AttackHistory.attack_type == result.attack_type,
                AttackHistory.src_ip == result.packet.get("src_ip", ""),
                AttackHistory.dst_ip == result.packet.get("dst_ip", ""),
            )
            .order_by(desc(AttackHistory.updated_at))
            .first()
        )
        replay_profile = {
            "syn_flood": "syn_flood",
            "icmp_flood": "icmp_flood",
            "port_scan": "port_scan",
            "brute_force": "brute_force",
            "mitm_arp_spoof": "mitm",
        }.get(result.attack_type, "mixed")
        if existing:
            existing.total_hits += 1
            existing.severity = result.severity
            existing.latest_confidence = float(result.packet.get("confidence", 0.0))
            existing.replay_profile = replay_profile
            return

        session.add(
            AttackHistory(
                attack_family=result.attack_family,
                attack_type=result.attack_type,
                src_ip=result.packet.get("src_ip", ""),
                dst_ip=result.packet.get("dst_ip", ""),
                severity=result.severity,
                total_hits=1,
                latest_confidence=float(result.packet.get("confidence", 0.0)),
                replay_profile=replay_profile,
            )
        )

    def _serialize_packet(self, packet: dict[str, Any], packet_id: int | None, malicious: bool) -> dict[str, Any]:
        return {
            "id": packet_id,
            "timestamp": packet["timestamp"].isoformat(),
            "src_ip": packet.get("src_ip", ""),
            "dst_ip": packet.get("dst_ip", ""),
            "src_port": int(packet.get("src_port") or 0),
            "dst_port": int(packet.get("dst_port") or 0),
            "protocol": packet.get("protocol", "OTHER"),
            "packet_size": int(packet.get("packet_size") or 0),
            "attack_family": packet.get("attack_family", "Normal"),
            "attack_type": packet.get("attack_type", "normal"),
            "severity": packet.get("severity", "low"),
            "is_malicious": malicious,
            "confidence": float(packet.get("confidence") or 0.0),
            "anomaly_score": float(packet.get("anomaly_score") or 0.0),
            "geo_country": packet.get("geo_country", "Unknown"),
            "geo_city": packet.get("geo_city", "Unknown"),
            "geo_lat": float(packet.get("geo_lat") or 0.0),
            "geo_lon": float(packet.get("geo_lon") or 0.0),
            "summary": packet.get("summary", ""),
        }

    def get_runtime_metrics(self) -> dict[str, Any]:
        now = datetime.now(UTC)
        packets_last_minute = [packet for packet in self.recent_packets if now - datetime.fromisoformat(packet["timestamp"]) <= timedelta(minutes=1)]
        alerts_last_hour = [alert for alert in self.recent_alerts if now - datetime.fromisoformat(alert["created_at"]) <= timedelta(hours=1)]
        protocol_counts = Counter(packet["protocol"] for packet in self.recent_packets)
        severity_counts = Counter(alert["severity"] for alert in self.recent_alerts)
        attack_counts = Counter(alert["attack_type"] for alert in self.recent_alerts)

        suspicious_ip_counter = Counter(alert["src_ip"] for alert in self.recent_alerts)
        suspicious_ips = [
            {"ip": ip, "count": count}
            for ip, count in suspicious_ip_counter.most_common(8)
        ]

        network_nodes_map: dict[str, dict[str, Any]] = {}
        for packet in self.recent_packets:
            if not packet["is_malicious"]:
                continue
            ip = packet["src_ip"]
            node = network_nodes_map.setdefault(
                ip,
                {
                    "ip": ip,
                    "country": packet["geo_country"],
                    "city": packet["geo_city"],
                    "lat": packet["geo_lat"],
                    "lon": packet["geo_lon"],
                    "count": 0,
                    "severity": packet["severity"],
                    "attack_type": packet["attack_type"],
                },
            )
            node["count"] += 1
            node["severity"] = packet["severity"]
            node["attack_type"] = packet["attack_type"]

        traffic_series = self._build_traffic_series(now)
        heatmap = self._build_heatmap()

        return {
            "packets_per_minute": len(packets_last_minute),
            "alerts_last_hour": len(alerts_last_hour),
            "capture": self.get_capture_state(),
            "protocol_breakdown": dict(protocol_counts),
            "severity_breakdown": dict(severity_counts),
            "attack_counts": dict(attack_counts),
            "top_suspicious_ips": suspicious_ips,
            "network_nodes": list(network_nodes_map.values()),
            "traffic_series": traffic_series,
            "heatmap": heatmap,
            "timeline": list(self.recent_alerts)[:12],
            "system_status": {
                "database": "online",
                "ml_model": "ready",
                "websocket_clients": self.manager.connection_count,
                "mode": self.capture_service.state.mode,
            },
        }

    def _build_traffic_series(self, now: datetime) -> list[dict[str, Any]]:
        buckets: list[dict[str, Any]] = []
        for offset in range(11, -1, -1):
            window_end = now - timedelta(seconds=offset * 10)
            window_start = window_end - timedelta(seconds=10)
            packets = [pkt for pkt in self.recent_packets if window_start <= datetime.fromisoformat(pkt["timestamp"]) < window_end]
            alerts = [alert for alert in self.recent_alerts if window_start <= datetime.fromisoformat(alert["created_at"]) < window_end]
            buckets.append(
                {
                    "label": window_end.strftime("%H:%M:%S"),
                    "packets": len(packets),
                    "alerts": len(alerts),
                    "malicious": len([pkt for pkt in packets if pkt["is_malicious"]]),
                }
            )
        return buckets

    def _build_heatmap(self) -> list[dict[str, Any]]:
        counter = Counter((alert["attack_family"], alert["severity"]) for alert in self.recent_alerts)
        rows = []
        for family in ["DoS/DDoS", "Probe", "R2L", "U2R"]:
            for severity in ["low", "medium", "high", "critical"]:
                rows.append({"family": family, "severity": severity, "value": counter.get((family, severity), 0)})
        return rows

    def get_logs(
        self,
        limit: int = 200,
        protocol: str | None = None,
        severity: str | None = None,
        ip_address: str | None = None,
        malicious_only: bool = False,
    ) -> list[dict[str, Any]]:
        with SessionLocal() as session:
            query = session.query(PacketLog).order_by(desc(PacketLog.timestamp))
            if protocol:
                query = query.filter(PacketLog.protocol == protocol.upper())
            if severity:
                query = query.filter(PacketLog.severity == severity.lower())
            if ip_address:
                query = query.filter((PacketLog.src_ip == ip_address) | (PacketLog.dst_ip == ip_address))
            if malicious_only:
                query = query.filter(PacketLog.is_malicious.is_(True))
            rows = query.limit(limit).all()
            return [self._packet_row_to_dict(row) for row in rows]

    def _packet_row_to_dict(self, row: PacketLog) -> dict[str, Any]:
        return {
            "id": row.id,
            "timestamp": row.timestamp.isoformat(),
            "src_ip": row.src_ip,
            "dst_ip": row.dst_ip,
            "src_port": row.src_port,
            "dst_port": row.dst_port,
            "protocol": row.protocol,
            "packet_size": row.packet_size,
            "attack_family": row.attack_family,
            "attack_type": row.attack_type,
            "severity": row.severity,
            "is_malicious": row.is_malicious,
            "confidence": row.confidence,
            "anomaly_score": row.anomaly_score,
            "geo_country": row.geo_country,
            "geo_city": row.geo_city,
            "geo_lat": row.geo_lat,
            "geo_lon": row.geo_lon,
            "summary": row.summary,
        }

    def get_alerts(self, limit: int = 120, severity: str | None = None) -> list[dict[str, Any]]:
        with SessionLocal() as session:
            query = session.query(Alert).order_by(desc(Alert.created_at))
            if severity:
                query = query.filter(Alert.severity == severity.lower())
            alerts = query.limit(limit).all()
            return [
                {
                    "id": alert.id,
                    "created_at": alert.created_at.isoformat(),
                    "severity": alert.severity,
                    "title": alert.title,
                    "description": alert.description,
                    "attack_family": alert.attack_family,
                    "attack_type": alert.attack_type,
                    "src_ip": alert.src_ip,
                    "dst_ip": alert.dst_ip,
                    "protocol": alert.protocol,
                    "confidence": alert.confidence,
                    "status": alert.status,
                }
                for alert in alerts
            ]

    def get_attack_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with SessionLocal() as session:
            history_rows = (
                session.query(AttackHistory)
                .order_by(desc(AttackHistory.updated_at))
                .limit(limit)
                .all()
            )
            return [
                {
                    "id": row.id,
                    "created_at": row.created_at.isoformat(),
                    "updated_at": row.updated_at.isoformat(),
                    "attack_family": row.attack_family,
                    "attack_type": row.attack_type,
                    "src_ip": row.src_ip,
                    "dst_ip": row.dst_ip,
                    "severity": row.severity,
                    "total_hits": row.total_hits,
                    "latest_confidence": row.latest_confidence,
                    "replay_profile": row.replay_profile,
                }
                for row in history_rows
            ]

    def export_logs_csv(self) -> Path:
        export_path = settings.export_dir / "nids_packet_logs.csv"
        rows = self.get_logs(limit=2000)
        with export_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()) if rows else ["timestamp", "src_ip", "dst_ip"])
            writer.writeheader()
            for row in rows:
                writer.writerow(row)
        return export_path

    def export_alerts_csv(self) -> Path:
        export_path = settings.export_dir / "nids_alerts.csv"
        rows = self.get_alerts(limit=1000)
        with export_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()) if rows else ["created_at", "severity", "title"])
            writer.writeheader()
            for row in rows:
                writer.writerow(row)
        return export_path

    def export_pdf_report(self) -> Path:
        export_path = settings.export_dir / "nids_report.pdf"
        metrics = self.get_runtime_metrics()
        pdf = canvas.Canvas(str(export_path), pagesize=A4)
        width, height = A4

        pdf.setFillColor(colors.HexColor("#07121F"))
        pdf.rect(0, 0, width, height, fill=1, stroke=0)
        pdf.setFillColor(colors.HexColor("#89F7FE"))
        pdf.setFont("Helvetica-Bold", 22)
        pdf.drawString(40, height - 60, "SentinelSphere NIDS Report")
        pdf.setFillColor(colors.white)
        pdf.setFont("Helvetica", 10)
        pdf.drawString(40, height - 84, datetime.now().strftime("Generated on %Y-%m-%d %H:%M:%S"))

        y = height - 130
        stats = [
            f"Packets/minute: {metrics['packets_per_minute']}",
            f"Alerts/hour: {metrics['alerts_last_hour']}",
            f"Capture mode: {metrics['capture']['mode']}",
            f"Active websocket clients: {metrics['system_status']['websocket_clients']}",
        ]
        for stat in stats:
            pdf.setFont("Helvetica-Bold", 12)
            pdf.setFillColor(colors.HexColor("#F8FAFC"))
            pdf.drawString(40, y, stat)
            y -= 22

        pdf.setFont("Helvetica-Bold", 14)
        pdf.setFillColor(colors.HexColor("#FBBF24"))
        pdf.drawString(40, y - 10, "Top suspicious IPs")
        y -= 36

        for item in metrics["top_suspicious_ips"][:6]:
            pdf.setFont("Helvetica", 11)
            pdf.setFillColor(colors.white)
            pdf.drawString(55, y, f"{item['ip']}  |  events: {item['count']}")
            y -= 18

        y -= 16
        pdf.setFillColor(colors.HexColor("#FB7185"))
        pdf.setFont("Helvetica-Bold", 14)
        pdf.drawString(40, y, "Recent Alerts")
        y -= 24
        for alert in metrics["timeline"][:8]:
            pdf.setFont("Helvetica", 10)
            pdf.setFillColor(colors.white)
            line = f"[{alert['severity'].upper()}] {alert['attack_type']} from {alert['src_ip']} -> {alert['dst_ip']}"
            pdf.drawString(50, y, line[:95])
            y -= 16
            if y < inch:
                pdf.showPage()
                pdf.setFillColor(colors.HexColor("#07121F"))
                pdf.rect(0, 0, width, height, fill=1, stroke=0)
                y = height - 50

        pdf.save()
        return export_path

    def _emit(self, payload: dict[str, Any]) -> None:
        if self.loop is None:
            return
        asyncio.run_coroutine_threadsafe(self.manager.broadcast(payload), self.loop)

