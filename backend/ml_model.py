from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from .config import settings


MODEL_FEATURES = [
    "src_port",
    "dst_port",
    "protocol_code",
    "packet_size",
    "payload_size",
    "ttl",
    "is_tcp",
    "is_udp",
    "is_icmp",
    "syn_flag",
    "ack_flag",
    "rst_flag",
    "fin_flag",
    "syn_rate_10s",
    "icmp_rate_10s",
    "unique_dst_ports_30s",
    "auth_attempt_rate_60s",
    "flow_volume_30s",
    "payload_ratio",
    "private_src",
    "private_dst",
]


PROTOCOL_CODES = {"TCP": 6, "UDP": 17, "ICMP": 1, "ARP": 2054, "OTHER": 0}


def _build_row(label: str, rng: np.random.Generator) -> dict[str, Any]:
    if label == "Normal":
        protocol = rng.choice(["TCP", "UDP"], p=[0.65, 0.35])
        packet_size = int(np.clip(rng.normal(420, 110), 60, 1400))
        dst_port = int(rng.choice([80, 443, 53, 123, 22, 8080], p=[0.2, 0.4, 0.15, 0.1, 0.05, 0.1]))
        syn_flag = int(protocol == "TCP" and rng.random() < 0.2)
        ack_flag = int(protocol == "TCP" and rng.random() < 0.55)
        icmp_rate = max(0.0, rng.normal(1.5, 0.7))
        syn_rate = max(0.0, rng.normal(6, 3))
        unique_ports = max(1.0, rng.normal(2, 1))
        auth_rate = max(0.0, rng.normal(1, 0.5))
        volume = max(10.0, rng.normal(55, 18))
    elif label == "DoS/DDoS":
        protocol = rng.choice(["TCP", "ICMP"], p=[0.7, 0.3])
        packet_size = int(np.clip(rng.normal(140, 50), 54, 900))
        dst_port = int(rng.choice([80, 443, 3389, 22]))
        syn_flag = int(protocol == "TCP")
        ack_flag = 0
        icmp_rate = max(10.0, rng.normal(95, 22))
        syn_rate = max(25.0, rng.normal(135, 35))
        unique_ports = max(1.0, rng.normal(3, 1.5))
        auth_rate = max(0.0, rng.normal(0.5, 0.4))
        volume = max(100.0, rng.normal(260, 70))
    elif label == "Probe":
        protocol = "TCP"
        packet_size = int(np.clip(rng.normal(110, 35), 54, 400))
        dst_port = int(rng.integers(1, 65535))
        syn_flag = 1
        ack_flag = 0
        icmp_rate = max(0.0, rng.normal(1.0, 0.7))
        syn_rate = max(12.0, rng.normal(60, 15))
        unique_ports = max(10.0, rng.normal(28, 6))
        auth_rate = max(0.0, rng.normal(2.0, 1.0))
        volume = max(20.0, rng.normal(90, 25))
    elif label == "R2L":
        protocol = "TCP"
        packet_size = int(np.clip(rng.normal(260, 70), 54, 900))
        dst_port = int(rng.choice([21, 22, 23, 25, 445, 3389]))
        syn_flag = int(rng.random() < 0.4)
        ack_flag = int(rng.random() < 0.5)
        icmp_rate = max(0.0, rng.normal(0.5, 0.4))
        syn_rate = max(3.0, rng.normal(18, 6))
        unique_ports = max(1.0, rng.normal(4, 2))
        auth_rate = max(8.0, rng.normal(30, 8))
        volume = max(20.0, rng.normal(70, 22))
    else:
        protocol = rng.choice(["ARP", "TCP"], p=[0.55, 0.45])
        packet_size = int(np.clip(rng.normal(180, 55), 42, 700))
        dst_port = int(rng.choice([0, 445, 139, 53]))
        syn_flag = int(protocol == "TCP" and rng.random() < 0.35)
        ack_flag = int(protocol == "TCP" and rng.random() < 0.25)
        icmp_rate = max(0.0, rng.normal(0.5, 0.3))
        syn_rate = max(1.0, rng.normal(10, 4))
        unique_ports = max(1.0, rng.normal(3, 1.2))
        auth_rate = max(0.0, rng.normal(2.0, 0.9))
        volume = max(10.0, rng.normal(50, 15))

    payload_size = int(max(0, packet_size - rng.integers(20, 80)))
    row = {
        "src_port": int(rng.integers(1024, 65535)),
        "dst_port": dst_port,
        "protocol": protocol,
        "protocol_code": PROTOCOL_CODES.get(protocol, 0),
        "packet_size": packet_size,
        "payload_size": payload_size,
        "ttl": int(np.clip(rng.normal(64, 20), 16, 255)),
        "is_tcp": int(protocol == "TCP"),
        "is_udp": int(protocol == "UDP"),
        "is_icmp": int(protocol == "ICMP"),
        "syn_flag": syn_flag,
        "ack_flag": ack_flag,
        "rst_flag": int(protocol == "TCP" and rng.random() < 0.08),
        "fin_flag": int(protocol == "TCP" and rng.random() < 0.08),
        "syn_rate_10s": round(float(syn_rate), 3),
        "icmp_rate_10s": round(float(icmp_rate), 3),
        "unique_dst_ports_30s": round(float(unique_ports), 3),
        "auth_attempt_rate_60s": round(float(auth_rate), 3),
        "flow_volume_30s": round(float(volume), 3),
        "payload_ratio": round(payload_size / max(packet_size, 1), 4),
        "private_src": int(rng.random() < 0.7),
        "private_dst": int(rng.random() < 0.85),
        "attack_family": label,
    }
    return row


def generate_synthetic_dataset(dataset_path: Path | None = None, rows_per_class: int = 300) -> pd.DataFrame:
    dataset_path = dataset_path or settings.dataset_path
    rng = np.random.default_rng(42)
    labels = ["Normal", "DoS/DDoS", "Probe", "R2L", "U2R"]
    records = [_build_row(label, rng) for label in labels for _ in range(rows_per_class)]
    dataset = pd.DataFrame.from_records(records)
    dataset.to_csv(dataset_path, index=False)
    return dataset


@dataclass(slots=True)
class PredictionResult:
    family: str
    confidence: float
    anomaly_score: float
    anomaly_flag: bool


class HybridMLModel:
    def __init__(self, model_path: Path | None = None, dataset_path: Path | None = None) -> None:
        self.model_path = model_path or settings.model_path
        self.dataset_path = dataset_path or settings.dataset_path
        self.scaler: StandardScaler | None = None
        self.classifier: RandomForestClassifier | None = None
        self.anomaly_model: IsolationForest | None = None
        self.label_encoder = LabelEncoder()
        self.ready = False

    def ensure_ready(self) -> None:
        if self.ready:
            return
        if self.model_path.exists():
            payload = joblib.load(self.model_path)
            self.scaler = payload["scaler"]
            self.classifier = payload["classifier"]
            self.anomaly_model = payload["anomaly_model"]
            self.label_encoder = payload["label_encoder"]
            self.ready = True
            return
        self.train()

    def train(self) -> dict[str, float]:
        dataset = pd.read_csv(self.dataset_path) if self.dataset_path.exists() else generate_synthetic_dataset(self.dataset_path)
        features = dataset[MODEL_FEATURES]
        labels = self.label_encoder.fit_transform(dataset["attack_family"])
        x_train, x_test, y_train, y_test = train_test_split(features, labels, test_size=0.2, random_state=42, stratify=labels)

        self.scaler = StandardScaler()
        x_train_scaled = self.scaler.fit_transform(x_train)
        x_test_scaled = self.scaler.transform(x_test)

        self.classifier = RandomForestClassifier(
            n_estimators=240,
            max_depth=14,
            min_samples_leaf=2,
            random_state=42,
            class_weight="balanced_subsample",
        )
        self.classifier.fit(x_train_scaled, y_train)
        accuracy = float(self.classifier.score(x_test_scaled, y_test))

        normal_rows = dataset[dataset["attack_family"] == "Normal"][MODEL_FEATURES]
        normal_scaled = self.scaler.transform(normal_rows)
        self.anomaly_model = IsolationForest(
            n_estimators=220,
            contamination=0.12,
            random_state=42,
        )
        self.anomaly_model.fit(normal_scaled)
        self.ready = True

        joblib.dump(
            {
                "scaler": self.scaler,
                "classifier": self.classifier,
                "anomaly_model": self.anomaly_model,
                "label_encoder": self.label_encoder,
            },
            self.model_path,
        )
        return {"classification_accuracy": accuracy}

    def vectorize(self, packet_features: dict[str, Any]) -> np.ndarray:
        vector = []
        protocol = str(packet_features.get("protocol", "OTHER")).upper()
        for feature in MODEL_FEATURES:
            if feature == "protocol_code":
                vector.append(PROTOCOL_CODES.get(protocol, 0))
                continue
            value = packet_features.get(feature, 0)
            if isinstance(value, bool):
                value = int(value)
            vector.append(float(value))
        return pd.DataFrame([vector], columns=MODEL_FEATURES)

    def predict(self, packet_features: dict[str, Any]) -> PredictionResult:
        self.ensure_ready()
        assert self.scaler is not None
        assert self.classifier is not None
        assert self.anomaly_model is not None

        vector = self.vectorize(packet_features)
        scaled = self.scaler.transform(vector)
        probabilities = self.classifier.predict_proba(scaled)[0]
        label_idx = int(np.argmax(probabilities))
        family = str(self.label_encoder.inverse_transform([label_idx])[0])
        confidence = float(probabilities[label_idx])

        anomaly_distance = float(self.anomaly_model.decision_function(scaled)[0])
        normalized_score = 1.0 / (1.0 + math.exp(anomaly_distance * 3.0))
        anomaly_flag = bool(self.anomaly_model.predict(scaled)[0] == -1 or normalized_score > 0.72)

        return PredictionResult(
            family=family,
            confidence=round(confidence, 4),
            anomaly_score=round(normalized_score, 4),
            anomaly_flag=anomaly_flag,
        )
