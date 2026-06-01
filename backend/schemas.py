from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=6, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    username: str


class StartCaptureRequest(BaseModel):
    mode: Literal["simulation", "live"] = "simulation"
    scenario: Literal["mixed", "benign", "syn_flood", "icmp_flood", "port_scan", "brute_force", "mitm"] = "mixed"
    interface: str | None = None


class CaptureStateResponse(BaseModel):
    running: bool
    mode: str
    scenario: str
    interface: str | None
    started_at: datetime | None = None
    message: str | None = None


class PacketEvent(BaseModel):
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    attack_family: str
    attack_type: str
    severity: str
    is_malicious: bool
    packet_size: int
    geo_country: str
    geo_lat: float
    geo_lon: float


class AlertResponse(BaseModel):
    id: int
    created_at: datetime
    severity: str
    title: str
    description: str
    attack_family: str
    attack_type: str
    src_ip: str
    dst_ip: str
    protocol: str
    confidence: float
    status: str

