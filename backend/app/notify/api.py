"""Notification channel configuration and test-send API.

GET    /notify/channels             — list configured channel targets
POST   /notify/channels             — add a channel target
DELETE /notify/channels/{id}        — remove
POST   /notify/channels/{id}/test   — send a test notification
POST   /notify/send                 — manually send to one or more channels
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import NotificationChannel
from app.notify.channels import NotificationPayload, dispatch
from app.security import actor, client_ip, session_role
from app.config import Settings

router = APIRouter(prefix="/notify", tags=["notify"])


def _ch_dict(c: NotificationChannel) -> dict:
    return {
        "id": c.id,
        "name": c.name,
        "channel": c.channel,
        "enabled": c.enabled,
        "config_keys": list((c.config or {}).keys()),  # never return values (may contain URLs)
        "min_severity": c.min_severity,
        "created_at": c.created_at.isoformat() if c.created_at else None,
    }


class CreatePayload(BaseModel):
    name: str
    channel: str                   # slack | teams | email | pagerduty
    config: dict = {}              # url, recipients, routing_key — stored; never logged
    enabled: bool = True
    min_severity: str = "high"     # critical | high | medium | low | info


class SendPayload(BaseModel):
    title: str
    body: str
    severity: str = "medium"
    channel_ids: list[int] | None = None   # None = all enabled


@router.get("/channels")
def list_channels(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(NotificationChannel).order_by(NotificationChannel.id)).scalars().all()
    return [_ch_dict(r) for r in rows]


@router.post("/channels", status_code=201)
def create_channel(
    payload: CreatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    ch = NotificationChannel(
        name=payload.name,
        channel=payload.channel,
        config=payload.config,
        enabled=payload.enabled,
        min_severity=payload.min_severity,
        created_at=datetime.now(timezone.utc),
    )
    session.add(ch)
    session.commit()
    session.refresh(ch)
    write_audit(session, "notify.channel.create", actor(request),
                target=payload.name, detail={"channel": payload.channel}, ip=client_ip(request))
    return _ch_dict(ch)


@router.delete("/channels/{ch_id}", status_code=204, response_model=None)
def delete_channel(
    ch_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    if session_role(request, Settings()) != "admin":
        raise HTTPException(403, detail="admin role required")
    ch = session.get(NotificationChannel, ch_id)
    if not ch:
        raise HTTPException(404)
    session.delete(ch)
    session.commit()
    write_audit(session, "notify.channel.delete", actor(request), target=str(ch_id), ip=client_ip(request))


@router.post("/channels/{ch_id}/test")
def test_channel(
    ch_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    ch = session.get(NotificationChannel, ch_id)
    if not ch:
        raise HTTPException(404)
    n = NotificationPayload(title="soc-center test notification", body="This is a test.", severity="info")
    result = dispatch(ch.channel, n, **(ch.config or {}))
    write_audit(session, "notify.test", actor(request), target=ch.name,
                detail={"ok": result.ok}, ip=client_ip(request))
    return {"ok": result.ok, "detail": result.detail}


@router.post("/send")
def send_notification(
    payload: SendPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(NotificationChannel).where(NotificationChannel.enabled == True)  # noqa: E712
    if payload.channel_ids:
        q = q.where(NotificationChannel.id.in_(payload.channel_ids))
    channels = session.execute(q).scalars().all()
    n = NotificationPayload(title=payload.title, body=payload.body, severity=payload.severity)
    results = []
    for ch in channels:
        result = dispatch(ch.channel, n, **(ch.config or {}))
        results.append({"channel_id": ch.id, "name": ch.name, "ok": result.ok, "detail": result.detail})
    write_audit(session, "notify.send", actor(request),
                detail={"title": payload.title, "channels": len(channels)}, ip=client_ip(request))
    return results
