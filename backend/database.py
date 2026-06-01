from __future__ import annotations

import enum
from datetime import datetime
from typing import Generator

from passlib.context import CryptContext
from sqlalchemy import Boolean, DateTime, Enum, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import settings


pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


class Base(DeclarativeBase):
    pass


class UserRole(str, enum.Enum):
    admin = "admin"
    user = "user"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255))
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), default=UserRole.user)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class PacketLog(Base):
    __tablename__ = "packet_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    src_port: Mapped[int] = mapped_column(Integer, default=0)
    dst_port: Mapped[int] = mapped_column(Integer, default=0)
    protocol: Mapped[str] = mapped_column(String(32), index=True)
    tcp_flags: Mapped[str] = mapped_column(String(32), default="")
    packet_size: Mapped[int] = mapped_column(Integer, default=0)
    ttl: Mapped[int] = mapped_column(Integer, default=0)
    payload_size: Mapped[int] = mapped_column(Integer, default=0)
    attack_family: Mapped[str] = mapped_column(String(32), default="Normal", index=True)
    attack_type: Mapped[str] = mapped_column(String(64), default="normal", index=True)
    severity: Mapped[str] = mapped_column(String(16), default="low", index=True)
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    geo_country: Mapped[str] = mapped_column(String(80), default="Unknown")
    geo_city: Mapped[str] = mapped_column(String(80), default="Unknown")
    geo_lat: Mapped[float] = mapped_column(Float, default=0.0)
    geo_lon: Mapped[float] = mapped_column(Float, default=0.0)
    summary: Mapped[str] = mapped_column(Text, default="")
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    attack_family: Mapped[str] = mapped_column(String(32), index=True)
    attack_type: Mapped[str] = mapped_column(String(64), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    protocol: Mapped[str] = mapped_column(String(32), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(16), default="open")
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")


class AttackHistory(Base):
    __tablename__ = "attack_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    attack_family: Mapped[str] = mapped_column(String(32), index=True)
    attack_type: Mapped[str] = mapped_column(String(64), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    total_hits: Mapped[int] = mapped_column(Integer, default=1)
    latest_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    replay_profile: Mapped[str] = mapped_column(String(64), default="mixed")


engine = create_engine(settings.database_url, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return pwd_context.verify(password, hashed_password)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as session:
        seed_users(session)


def seed_users(session: Session) -> None:
    defaults = [
        (settings.default_admin_user, settings.default_admin_password, UserRole.admin),
        (settings.default_analyst_user, settings.default_analyst_password, UserRole.user),
    ]
    for username, password, role in defaults:
        existing = session.query(User).filter(User.username == username).first()
        if existing:
            continue
        session.add(User(username=username, hashed_password=hash_password(password), role=role))
    session.commit()
