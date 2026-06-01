from __future__ import annotations

import logging
import random
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable

try:
    from scapy.all import ARP, AsyncSniffer, Ether, ICMP, IP, Raw, TCP, UDP  # type: ignore
except Exception:  # pragma: no cover - optional dependency at runtime
    ARP = AsyncSniffer = Ether = ICMP = IP = Raw = TCP = UDP = None


logger = logging.getLogger(__name__)


ATTACK_GEO = {
    "port_scan": {"country": "Germany", "city": "Frankfurt", "latitude": 50.1109, "longitude": 8.6821},
    "syn_flood": {"country": "Singapore", "city": "Singapore", "latitude": 1.3521, "longitude": 103.8198},
    "icmp_flood": {"country": "Netherlands", "city": "Amsterdam", "latitude": 52.3676, "longitude": 4.9041},
    "brute_force": {"country": "United States", "city": "Ashburn", "latitude": 39.0438, "longitude": -77.4874},
    "mitm": {"country": "Private Network", "city": "Branch Office", "latitude": 19.076, "longitude": 72.8777},
}


@dataclass(slots=True)
class CaptureState:
    running: bool = False
    mode: str = "simulation"
    scenario: str = "mixed"
    interface: str | None = None
    started_at: datetime | None = None
    message: str | None = None


class PacketFeatureExtractor:
    TCP_FLAGS = [
        ("F", 0x01),
        ("S", 0x02),
        ("R", 0x04),
        ("P", 0x08),
        ("A", 0x10),
        ("U", 0x20),
        ("E", 0x40),
        ("C", 0x80),
    ]

    def from_scapy_packet(self, packet: Any) -> dict[str, Any]:
        now = datetime.now(UTC)
        record: dict[str, Any] = {
            "timestamp": now,
            "src_ip": "0.0.0.0",
            "dst_ip": "0.0.0.0",
            "src_port": 0,
            "dst_port": 0,
            "protocol": "OTHER",
            "packet_size": len(bytes(packet)),
            "payload_size": 0,
            "ttl": 0,
            "tcp_flags": "",
            "src_mac": "",
            "dst_mac": "",
            "arp_claim_ip": "",
        }
        if Ether and packet.haslayer(Ether):
            record["src_mac"] = str(packet[Ether].src)
            record["dst_mac"] = str(packet[Ether].dst)
        if IP and packet.haslayer(IP):
            record["src_ip"] = str(packet[IP].src)
            record["dst_ip"] = str(packet[IP].dst)
            record["ttl"] = int(packet[IP].ttl)
        if TCP and packet.haslayer(TCP):
            record["protocol"] = "TCP"
            record["src_port"] = int(packet[TCP].sport)
            record["dst_port"] = int(packet[TCP].dport)
            record["tcp_flags"] = self._format_tcp_flags(int(packet[TCP].flags))
        elif UDP and packet.haslayer(UDP):
            record["protocol"] = "UDP"
            record["src_port"] = int(packet[UDP].sport)
            record["dst_port"] = int(packet[UDP].dport)
        elif ICMP and packet.haslayer(ICMP):
            record["protocol"] = "ICMP"
        elif ARP and packet.haslayer(ARP):
            record["protocol"] = "ARP"
            record["src_ip"] = str(packet[ARP].psrc)
            record["dst_ip"] = str(packet[ARP].pdst)
            record["arp_claim_ip"] = str(packet[ARP].psrc)
            record["src_mac"] = str(packet[ARP].hwsrc)
        if Raw and packet.haslayer(Raw):
            record["payload_size"] = len(bytes(packet[Raw].load))
        else:
            record["payload_size"] = max(record["packet_size"] - 54, 0)
        return record

    def _format_tcp_flags(self, flags_value: int) -> str:
        return "".join(symbol for symbol, mask in self.TCP_FLAGS if flags_value & mask)


class EnterpriseTrafficSimulator:
    def __init__(self) -> None:
        self.random = random.Random(42)
        self.attack_queue: deque[str] = deque()

    def queue_scenario(self, scenario: str) -> None:
        self.attack_queue.append(scenario)

    def generate_tick(self, scenario: str) -> list[dict[str, Any]]:
        packets = [self._normal_packet() for _ in range(self.random.randint(3, 7))]
        active_scenario = self.attack_queue.popleft() if self.attack_queue else scenario

        if active_scenario == "mixed":
            roll = self.random.random()
            if roll < 0.18:
                packets.extend(self._syn_flood_burst())
            elif roll < 0.34:
                packets.extend(self._port_scan_burst())
            elif roll < 0.48:
                packets.extend(self._icmp_flood_burst())
            elif roll < 0.62:
                packets.extend(self._brute_force_burst())
            elif roll < 0.72:
                packets.extend(self._mitm_burst())
        elif active_scenario == "syn_flood":
            packets.extend(self._syn_flood_burst())
        elif active_scenario == "icmp_flood":
            packets.extend(self._icmp_flood_burst())
        elif active_scenario == "port_scan":
            packets.extend(self._port_scan_burst())
        elif active_scenario == "brute_force":
            packets.extend(self._brute_force_burst())
        elif active_scenario == "mitm":
            packets.extend(self._mitm_burst())

        return packets

    def _normal_packet(self) -> dict[str, Any]:
        src_ip = self.random.choice(["10.0.1.12", "10.0.1.16", "10.0.2.24", "172.16.5.33"])
        dst_ip = self.random.choice(["10.0.4.10", "10.0.4.11", "8.8.8.8", "1.1.1.1", "172.16.2.19"])
        protocol = self.random.choices(["TCP", "UDP", "ICMP"], weights=[0.6, 0.3, 0.1])[0]
        dst_port = self.random.choice([80, 443, 53, 22, 8080, 3306]) if protocol != "ICMP" else 0
        tcp_flags = self.random.choice(["A", "PA", "SA", ""])
        packet_size = self.random.randint(72, 900)
        return {
            "timestamp": datetime.now(UTC),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": self.random.randint(1024, 65535),
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_size": packet_size,
            "payload_size": max(packet_size - self.random.randint(40, 80), 0),
            "ttl": self.random.choice([48, 56, 64, 128]),
            "tcp_flags": tcp_flags if protocol == "TCP" else "",
            "src_mac": f"00:16:3e:0{self.random.randint(1, 9)}:aa:{self.random.randint(10, 99)}",
            "dst_mac": "00:50:56:a1:33:10",
            "geo": {"country": "Private Network", "city": "HQ Datacenter", "latitude": 28.6139, "longitude": 77.209},
        }

    def _syn_flood_burst(self) -> list[dict[str, Any]]:
        attackers = ["45.77.201.10", "198.51.100.27", "203.0.113.45", "203.0.113.118"]
        geo = ATTACK_GEO["syn_flood"]
        return [
            {
                "timestamp": datetime.now(UTC),
                "src_ip": self.random.choice(attackers),
                "dst_ip": "10.0.4.10",
                "src_port": self.random.randint(1024, 65535),
                "dst_port": 443,
                "protocol": "TCP",
                "packet_size": self.random.randint(64, 96),
                "payload_size": 0,
                "ttl": self.random.choice([32, 48, 64]),
                "tcp_flags": "S",
                "src_mac": "4c:5e:0c:aa:10:77",
                "dst_mac": "00:50:56:a1:33:10",
                "geo": geo,
            }
            for _ in range(90)
        ]

    def _port_scan_burst(self) -> list[dict[str, Any]]:
        geo = ATTACK_GEO["port_scan"]
        attacker = "185.220.101.4"
        return [
            {
                "timestamp": datetime.now(UTC),
                "src_ip": attacker,
                "dst_ip": "10.0.4.11",
                "src_port": self.random.randint(20000, 60000),
                "dst_port": port,
                "protocol": "TCP",
                "packet_size": self.random.randint(60, 88),
                "payload_size": 0,
                "ttl": 46,
                "tcp_flags": "S",
                "src_mac": "00:16:3e:17:aa:88",
                "dst_mac": "00:50:56:a1:33:11",
                "geo": geo,
            }
            for port in range(20, 52)
        ]

    def _icmp_flood_burst(self) -> list[dict[str, Any]]:
        geo = ATTACK_GEO["icmp_flood"]
        attacker = "145.14.145.22"
        return [
            {
                "timestamp": datetime.now(UTC),
                "src_ip": attacker,
                "dst_ip": "10.0.4.10",
                "src_port": 0,
                "dst_port": 0,
                "protocol": "ICMP",
                "packet_size": self.random.randint(84, 140),
                "payload_size": self.random.randint(32, 64),
                "ttl": 52,
                "tcp_flags": "",
                "src_mac": "00:16:3e:ff:10:02",
                "dst_mac": "00:50:56:a1:33:10",
                "geo": geo,
            }
            for _ in range(68)
        ]

    def _brute_force_burst(self) -> list[dict[str, Any]]:
        geo = ATTACK_GEO["brute_force"]
        attacker = "44.195.16.4"
        return [
            {
                "timestamp": datetime.now(UTC),
                "src_ip": attacker,
                "dst_ip": "10.0.4.20",
                "src_port": self.random.randint(20000, 55000),
                "dst_port": self.random.choice([22, 3389, 445]),
                "protocol": "TCP",
                "packet_size": self.random.randint(110, 280),
                "payload_size": self.random.randint(24, 160),
                "ttl": 54,
                "tcp_flags": self.random.choice(["S", "PA", "A"]),
                "src_mac": "00:16:3e:11:cc:54",
                "dst_mac": "00:50:56:a1:44:20",
                "geo": geo,
            }
            for _ in range(28)
        ]

    def _mitm_burst(self) -> list[dict[str, Any]]:
        geo = ATTACK_GEO["mitm"]
        claimed_ip = "10.0.1.1"
        macs = ["de:ad:be:ef:10:01", "de:ad:be:ef:10:02", "00:50:56:bb:33:44"]
        return [
            {
                "timestamp": datetime.now(UTC),
                "src_ip": claimed_ip,
                "dst_ip": "10.0.1.55",
                "src_port": 0,
                "dst_port": 0,
                "protocol": "ARP",
                "packet_size": 60,
                "payload_size": 18,
                "ttl": 0,
                "tcp_flags": "",
                "src_mac": mac,
                "dst_mac": "ff:ff:ff:ff:ff:ff",
                "arp_claim_ip": claimed_ip,
                "geo": geo,
            }
            for mac in macs
            for _ in range(8)
        ]


class PacketSnifferService:
    def __init__(self, packet_handler: Callable[[dict[str, Any]], None]) -> None:
        self.packet_handler = packet_handler
        self.state = CaptureState()
        self.extractor = PacketFeatureExtractor()
        self.simulator = EnterpriseTrafficSimulator()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.sniffer: Any | None = None
        self.lock = threading.Lock()

    def start(self, mode: str, scenario: str, interface: str | None = None) -> CaptureState:
        with self.lock:
            if self.state.running:
                self.state.message = "Capture already running."
                return self.state
            self.stop_event.clear()
            self.state = CaptureState(
                running=True,
                mode=mode,
                scenario=scenario,
                interface=interface,
                started_at=datetime.now(UTC),
                message="Capture started successfully.",
            )
            if mode == "live":
                try:
                    self._start_live(interface)
                except Exception as exc:
                    logger.warning("Live capture unavailable, falling back to simulation: %s", exc)
                    self.state.mode = "simulation"
                    self.state.message = f"Live capture unavailable ({exc}). Falling back to simulation mode."
                    self._start_simulation(scenario)
            else:
                self._start_simulation(scenario)
            return self.state

    def stop(self) -> CaptureState:
        with self.lock:
            if not self.state.running:
                self.state.message = "Capture already stopped."
                return self.state
            self.stop_event.set()
            if self.sniffer is not None:
                try:
                    self.sniffer.stop()
                except Exception:
                    logger.debug("Sniffer stop raised", exc_info=True)
                self.sniffer = None
            if self.thread and self.thread.is_alive():
                self.thread.join(timeout=2.0)
            self.thread = None
            self.state.running = False
            self.state.message = "Capture stopped."
            return self.state

    def replay_attack(self, profile: str) -> None:
        self.simulator.queue_scenario(profile)
        if not self.state.running:
            self.start(mode="simulation", scenario=profile)

    def _start_simulation(self, scenario: str) -> None:
        self.thread = threading.Thread(target=self._simulation_loop, args=(scenario,), daemon=True)
        self.thread.start()

    def _simulation_loop(self, scenario: str) -> None:
        while not self.stop_event.is_set():
            for packet in self.simulator.generate_tick(scenario):
                try:
                    self.packet_handler(packet)
                except Exception:
                    logger.exception("Failed to process simulated packet")
            time.sleep(0.45)

    def _start_live(self, interface: str | None) -> None:
        if AsyncSniffer is None:
            raise RuntimeError("Scapy is not installed")
        self.sniffer = AsyncSniffer(store=False, prn=self._handle_live_packet, iface=interface)
        self.sniffer.start()

    def _handle_live_packet(self, packet: Any) -> None:
        if self.stop_event.is_set():
            return
        record = self.extractor.from_scapy_packet(packet)
        try:
            self.packet_handler(record)
        except Exception:
            logger.exception("Failed to process captured packet")

