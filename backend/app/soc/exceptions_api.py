"""Alert exceptions CRUD API.

GET    /alert-exceptions          — list all
POST   /alert-exceptions          — create
GET    /alert-exceptions/{id}     — get one
PATCH  /alert-exceptions/{id}     — enable/disable, update expiry
DELETE /alert-exceptions/{id}     — delete (admin only)
POST   /alert-exceptions/preview  — preview: how many recent alerts would be suppressed
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert, AlertException
from app.security import actor, client_ip, session_role
from app.soc.exceptions import _get_field, _matches_value

router = APIRouter(prefix="/alert-exceptions", tags=["soc"])


def _exc_dict(e: AlertException) -> dict:
    return {
        "id": e.id,
        "rule_id": e.rule_id,
        "field": e.field,
        "value": e.value,
        "reason": e.reason,
        "expires_at": e.expires_at.isoformat() if e.expires_at else None,
        "enabled": e.enabled,
        "suppressed_count": e.suppressed_count,
        "created_by": e.created_by,
        "created_at": e.created_at.isoformat() if e.created_at else None,
    }


class CreatePayload(BaseModel):
    rule_id: str | None = None
    field: str
    value: str
    reason: str | None = None
    expires_at: datetime | None = None


class PatchPayload(BaseModel):
    enabled: bool | None = None
    reason: str | None = None
    expires_at: datetime | None = None


class PreviewPayload(BaseModel):
    rule_id: str | None = None
    field: str
    value: str
    days: int = 7


@router.get("")
def list_exceptions(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(AlertException).order_by(AlertException.id.desc())).scalars().all()
    return [_exc_dict(e) for e in rows]


@router.post("", status_code=201)
def create_exception(
    payload: CreatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    exc = AlertException(
        rule_id=payload.rule_id,
        field=payload.field,
        value=payload.value,
        reason=payload.reason,
        expires_at=payload.expires_at,
        enabled=True,
        suppressed_count=0,
        created_by=actor(request),
        created_at=datetime.now(timezone.utc),
    )
    session.add(exc)
    session.commit()
    session.refresh(exc)
    write_audit(session, "exception.create", actor(request), target=str(exc.id),
                detail={"field": exc.field, "value": exc.value}, ip=client_ip(request))
    return _exc_dict(exc)


@router.get("/{exc_id}")
def get_exception(exc_id: int, session: Session = Depends(get_session)) -> dict:
    e = session.get(AlertException, exc_id)
    if not e:
        raise HTTPException(404)
    return _exc_dict(e)


@router.patch("/{exc_id}")
def patch_exception(
    exc_id: int,
    payload: PatchPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    e = session.get(AlertException, exc_id)
    if not e:
        raise HTTPException(404)
    if payload.enabled is not None:
        e.enabled = payload.enabled
    if payload.reason is not None:
        e.reason = payload.reason
    if payload.expires_at is not None:
        e.expires_at = payload.expires_at
    session.commit()
    session.refresh(e)
    write_audit(session, "exception.patch", actor(request), target=str(exc_id),
                detail=payload.model_dump(exclude_none=True), ip=client_ip(request))
    return _exc_dict(e)


@router.delete("/{exc_id}", status_code=204, response_model=None)
def delete_exception(
    exc_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    from app.config import Settings
    if session_role(request, Settings()) != "admin":
        raise HTTPException(403, detail="admin role required")
    e = session.get(AlertException, exc_id)
    if not e:
        raise HTTPException(404)
    session.delete(e)
    session.commit()
    write_audit(session, "exception.delete", actor(request), target=str(exc_id), ip=client_ip(request))


@router.post("/preview")
def preview_exception(
    payload: PreviewPayload,
    session: Session = Depends(get_session),
) -> dict:
    """Count recent alerts that would be suppressed by this exception."""
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc) - timedelta(days=payload.days)
    alerts = session.execute(
        select(Alert).where(Alert.ingested_at >= cutoff).limit(10000)
    ).scalars().all()

    matched = 0
    for a in alerts:
        if payload.rule_id and payload.rule_id != (a.rule_id or a.source):
            continue
        alert_dict = {
            "source_ip": a.source_ip, "dest_ip": a.dest_ip,
            "host": a.host, "title": a.title, "source": a.source,
            "rule_id": a.rule_id,
        }
        actual = _get_field(alert_dict, payload.field)
        if actual and _matches_value(actual, payload.value, payload.field):
            matched += 1

    return {"would_suppress": matched, "checked": len(alerts), "days": payload.days}
