from __future__ import annotations

from datetime import UTC, datetime

from backend.detection_engine import DetectionEngine, GeoLocator
from backend.ml_model import PredictionResult


class StubMLModel:
    def predict(self, packet):
        return PredictionResult(family="Normal", confidence=0.92, anomaly_score=0.08, anomaly_flag=False)


def base_packet(**overrides):
    packet = {
        "timestamp": datetime.now(UTC),
        "src_ip": "198.51.100.10",
        "dst_ip": "10.0.4.10",
        "src_port": 40404,
        "dst_port": 443,
        "protocol": "TCP",
        "packet_size": 64,
        "payload_size": 0,
        "ttl": 48,
        "tcp_flags": "S",
        "src_mac": "aa:bb:cc:dd:ee:ff",
    }
    packet.update(overrides)
    return packet


def test_syn_flood_signature_triggers():
    detector = DetectionEngine(ml_model=StubMLModel(), geo_locator=GeoLocator(enabled=False))

    final = None
    for _ in range(72):
        final = detector.analyze(base_packet())

    assert final is not None
    assert final.malicious is True
    assert final.attack_type == "syn_flood"
    assert final.severity == "critical"


def test_port_scan_signature_triggers():
    detector = DetectionEngine(ml_model=StubMLModel(), geo_locator=GeoLocator(enabled=False))

    final = None
    for port in range(20, 44):
        final = detector.analyze(base_packet(dst_port=port))

    assert final is not None
    assert final.malicious is True
    assert final.attack_type == "port_scan"
    assert final.attack_family == "Probe"


def test_distributed_syn_flood_triggers_on_target_rate():
    detector = DetectionEngine(ml_model=StubMLModel(), geo_locator=GeoLocator(enabled=False))

    final = None
    for index in range(28):
        final = detector.analyze(
            base_packet(
                src_ip=f"203.0.113.{10 + (index % 4)}",
                src_port=41000 + index,
            )
        )

    assert final is not None
    assert final.malicious is True
    assert final.attack_type == "syn_flood"
    assert final.attack_family == "DoS/DDoS"


def test_brute_force_signature_triggers():
    detector = DetectionEngine(ml_model=StubMLModel(), geo_locator=GeoLocator(enabled=False))

    final = None
    for _ in range(18):
        final = detector.analyze(base_packet(dst_ip="10.0.4.20", dst_port=22, tcp_flags="PA", payload_size=160))

    assert final is not None
    assert final.malicious is True
    assert final.attack_type == "brute_force"
    assert final.attack_family == "R2L"
