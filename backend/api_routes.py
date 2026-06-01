from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from .auth import authenticate_user, create_access_token, get_current_user, require_role
from .database import User, UserRole, get_db
from .schemas import LoginRequest, StartCaptureRequest, TokenResponse


router = APIRouter()
limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])


@limiter.limit("6/minute")
@router.post("/auth/login", response_model=TokenResponse)
def login(request: Request, payload: LoginRequest, db: Annotated[Session, Depends(get_db)]) -> TokenResponse:
    user = authenticate_user(db, payload.username, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    token = create_access_token(subject=user.username, role=user.role.value)
    return TokenResponse(access_token=token, role=user.role.value, username=user.username)


@router.get("/auth/me")
def me(user: Annotated[User, Depends(get_current_user)]) -> dict[str, str]:
    return {"username": user.username, "role": user.role.value}


@router.get("/capture-state")
def capture_state(request: Request, user: Annotated[User, Depends(get_current_user)]) -> dict:
    return request.app.state.controller.get_capture_state()


@limiter.limit("20/minute")
@router.post("/start-capture")
def start_capture(
    request: Request,
    payload: StartCaptureRequest,
    user: Annotated[User, Depends(require_role(UserRole.admin))],
) -> dict:
    return request.app.state.controller.start_capture(payload.mode, payload.scenario, payload.interface)


@router.post("/stop-capture")
def stop_capture(
    request: Request,
    user: Annotated[User, Depends(require_role(UserRole.admin))],
) -> dict:
    return request.app.state.controller.stop_capture()


@router.get("/get-logs")
def get_logs(
    request: Request,
    user: Annotated[User, Depends(get_current_user)],
    limit: int = Query(default=200, ge=1, le=2000),
    protocol: str | None = None,
    severity: str | None = None,
    ip_address: str | None = None,
    malicious_only: bool = False,
) -> list[dict]:
    return request.app.state.controller.get_logs(
        limit=limit,
        protocol=protocol,
        severity=severity,
        ip_address=ip_address,
        malicious_only=malicious_only,
    )


@router.get("/alerts")
def get_alerts(
    request: Request,
    user: Annotated[User, Depends(get_current_user)],
    limit: int = Query(default=120, ge=1, le=1000),
    severity: str | None = None,
) -> list[dict]:
    return request.app.state.controller.get_alerts(limit=limit, severity=severity)


@router.get("/metrics")
def get_metrics(request: Request, user: Annotated[User, Depends(get_current_user)]) -> dict:
    return request.app.state.controller.get_runtime_metrics()


@router.get("/attack-history")
def get_attack_history(
    request: Request,
    user: Annotated[User, Depends(get_current_user)],
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict]:
    return request.app.state.controller.get_attack_history(limit=limit)


@router.post("/simulations/replay/{history_id}")
def replay_attack(
    history_id: int,
    request: Request,
    user: Annotated[User, Depends(require_role(UserRole.admin))],
) -> dict:
    entries = request.app.state.controller.get_attack_history(limit=500)
    match = next((entry for entry in entries if entry["id"] == history_id), None)
    if not match:
        raise HTTPException(status_code=404, detail="Attack history entry not found.")
    return request.app.state.controller.replay_attack(match["replay_profile"])


@router.get("/export/logs.csv")
def export_logs_csv(request: Request, user: Annotated[User, Depends(get_current_user)]) -> FileResponse:
    export_path: Path = request.app.state.controller.export_logs_csv()
    return FileResponse(export_path, filename=export_path.name, media_type="text/csv")


@router.get("/export/alerts.csv")
def export_alerts_csv(request: Request, user: Annotated[User, Depends(get_current_user)]) -> FileResponse:
    export_path: Path = request.app.state.controller.export_alerts_csv()
    return FileResponse(export_path, filename=export_path.name, media_type="text/csv")


@router.get("/export/report.pdf")
def export_report_pdf(request: Request, user: Annotated[User, Depends(get_current_user)]) -> FileResponse:
    export_path: Path = request.app.state.controller.export_pdf_report()
    return FileResponse(export_path, filename=export_path.name, media_type="application/pdf")
