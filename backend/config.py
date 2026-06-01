from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"


@dataclass(slots=True)
class Settings:
    app_name: str = "SentinelSphere NIDS"
    environment: str = os.getenv("NIDS_ENV", "development")
    host: str = os.getenv("NIDS_HOST", "0.0.0.0")
    port: int = int(os.getenv("NIDS_PORT", "8000"))
    frontend_origin: str = os.getenv("NIDS_FRONTEND_ORIGIN", "http://localhost:5173")
    jwt_secret: str = os.getenv("NIDS_JWT_SECRET", "sentinelsphere-dev-secret")
    jwt_algorithm: str = "HS256"
    token_expiry_minutes: int = int(os.getenv("NIDS_TOKEN_EXPIRY_MINUTES", "480"))
    database_url: str = os.getenv("NIDS_DATABASE_URL", f"sqlite:///{(BASE_DIR / 'data' / 'nids.db').as_posix()}")
    model_path: Path = field(default_factory=lambda: DATA_DIR / "trained_model.pkl")
    dataset_path: Path = field(default_factory=lambda: DATA_DIR / "dataset.csv")
    alert_log_path: Path = field(default_factory=lambda: LOG_DIR / "alerts.log")
    online_geoip_enabled: bool = os.getenv("NIDS_ENABLE_GEOIP", "true").lower() == "true"
    default_admin_user: str = os.getenv("NIDS_ADMIN_USERNAME", "priyaansh")
    default_admin_password: str = os.getenv("NIDS_ADMIN_PASSWORD", "priyaansh21")
    default_analyst_user: str = os.getenv("NIDS_ANALYST_USERNAME", "analyst")
    default_analyst_password: str = os.getenv("NIDS_ANALYST_PASSWORD", "Analyst@123")
    export_dir: Path = field(default_factory=lambda: BASE_DIR / "artifacts")
    max_realtime_events: int = int(os.getenv("NIDS_MAX_REALTIME_EVENTS", "250"))


settings = Settings()
DATA_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)
settings.export_dir.mkdir(parents=True, exist_ok=True)

