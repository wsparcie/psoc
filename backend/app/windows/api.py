"""Change window API.

GET    /windows              — list change windows
POST   /windows              — create
PUT    /windows/{id}         — update
DELETE /windows/{id}         — remove
GET    /windows/active       — returns {active: bool, window: ...}
POST   /windows/check        — 200 if active, 503 if blocked
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import ChangeWindow
from app.security import actor, client_ip
from app.windows.enforce import check_window_active, ChangeWindowBlocked

router = APIRouter(prefix="/windows", tags=["windows"])


class WindowPayload(BaseModel):
    name: str
    cron: str
    duration_minutes: int = 60
    enabled: bool = True


def _row(w: ChangeWindow) -> dict:
    return {
        "id": w.id,
        "name": w.name,
        "cron": w.cron,
        "duration_minutes": w.duration_minutes,
        "enabled": w.enabled,
        "created_at": w.created_at.isoformat() if w.created_at else None,
    }


@router.get("")
def list_windows(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(ChangeWindow).order_by(ChangeWindow.id)).scalars().all()
    return [_row(r) for r in rows]


@router.post("", status_code=201)
def create_window(
    payload: WindowPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    w = ChangeWindow(
        name=payload.name,
        cron=payload.cron,
        duration_minutes=payload.duration_minutes,
        enabled=payload.enabled,
        created_at=datetime.now(timezone.utc),
    )
    session.add(w)
    session.commit()
    session.refresh(w)
    write_audit(session, "window.create", actor(request), target=payload.name,
                ip=client_ip(request))
    return _row(w)


@router.put("/{win_id}")
def update_window(
    win_id: int,
    payload: WindowPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    w = session.get(ChangeWindow, win_id)
    if not w:
        raise HTTPException(404)
    w.name = payload.name
    w.cron = payload.cron
    w.duration_minutes = payload.duration_minutes
    w.enabled = payload.enabled
    session.commit()
    write_audit(session, "window.update", actor(request), target=payload.name,
                ip=client_ip(request))
    return _row(w)


@router.delete("/{win_id}", status_code=204, response_model=None)
def delete_window(win_id: int, request: Request, session: Session = Depends(get_session)) -> None:
    w = session.get(ChangeWindow, win_id)
    if not w:
        raise HTTPException(404)
    session.delete(w)
    session.commit()
    write_audit(session, "window.delete", actor(request), target=str(win_id),
                ip=client_ip(request))


@router.get("/active")
def get_active(session: Session = Depends(get_session)) -> dict:
    windows = session.execute(select(ChangeWindow)).scalars().all()
    now = datetime.now(timezone.utc)
    for w in windows:
        if not w.enabled:
            continue
        from app.windows.enforce import is_window_active
        if is_window_active(w.cron, w.duration_minutes, now):
            return {"active": True, "window": _row(w)}
    return {"active": False, "window": None}


@router.post("/check")
def check(session: Session = Depends(get_session)) -> dict:
    """Return 200 if inside a change window, 503 otherwise."""
    windows = session.execute(select(ChangeWindow)).scalars().all()
    try:
        check_window_active(windows)
        return {"active": True}
    except ChangeWindowBlocked as exc:
        raise HTTPException(503, detail=str(exc))
