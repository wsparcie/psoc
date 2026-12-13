"""SOAR playbook CRUD + run history API.

GET    /soar/playbooks              — list
POST   /soar/playbooks              — create
GET    /soar/playbooks/{id}         — get one
PATCH  /soar/playbooks/{id}         — update
DELETE /soar/playbooks/{id}         — delete (admin)
POST   /soar/playbooks/{id}/test    — test against a sample alert dict
GET    /soar/runs                   — list recent runs (filterable by playbook/alert)
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert, Playbook, PlaybookRun
from app.security import actor, client_ip, session_role
from app.config import Settings

router = APIRouter(prefix="/soar", tags=["soar"])


def _pb_dict(p: Playbook) -> dict:
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "enabled": p.enabled,
        "priority": p.priority,
        "stop_on_match": p.stop_on_match,
        "conditions": p.conditions,
        "actions": p.actions,
        "run_count": p.run_count,
        "last_triggered_at": p.last_triggered_at.isoformat() if p.last_triggered_at else None,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


def _run_dict(r: PlaybookRun) -> dict:
    return {
        "id": r.id,
        "playbook_id": r.playbook_id,
        "alert_id": r.alert_id,
        "status": r.status,
        "action_log": r.action_log,
        "triggered_at": r.triggered_at.isoformat() if r.triggered_at else None,
    }


class CreatePayload(BaseModel):
    name: str
    description: str | None = None
    enabled: bool = True
    priority: int = 100
    stop_on_match: bool = True
    conditions: list[dict] = []
    actions: list[dict] = []


class PatchPayload(BaseModel):
    name: str | None = None
    description: str | None = None
    enabled: bool | None = None
    priority: int | None = None
    stop_on_match: bool | None = None
    conditions: list[dict] | None = None
    actions: list[dict] | None = None


class TestPayload(BaseModel):
    alert: dict  # alert fields to test conditions against


@router.get("/playbooks")
def list_playbooks(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(Playbook).order_by(Playbook.priority, Playbook.id)
    ).scalars().all()
    return [_pb_dict(p) for p in rows]


@router.post("/playbooks", status_code=201)
def create_playbook(
    payload: CreatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    p = Playbook(
        name=payload.name,
        description=payload.description,
        enabled=payload.enabled,
        priority=payload.priority,
        stop_on_match=payload.stop_on_match,
        conditions=payload.conditions,
        actions=payload.actions,
        run_count=0,
        created_at=datetime.now(timezone.utc),
    )
    session.add(p)
    session.commit()
    session.refresh(p)
    write_audit(session, "soar.create", actor(request), target=payload.name, ip=client_ip(request))
    return _pb_dict(p)


@router.get("/playbooks/{pb_id}")
def get_playbook(pb_id: int, session: Session = Depends(get_session)) -> dict:
    p = session.get(Playbook, pb_id)
    if not p:
        raise HTTPException(404)
    return _pb_dict(p)


@router.patch("/playbooks/{pb_id}")
def patch_playbook(
    pb_id: int,
    payload: PatchPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    p = session.get(Playbook, pb_id)
    if not p:
        raise HTTPException(404)
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(p, field, value)
    session.commit()
    session.refresh(p)
    write_audit(session, "soar.patch", actor(request), target=str(pb_id),
                detail=payload.model_dump(exclude_none=True), ip=client_ip(request))
    return _pb_dict(p)


@router.delete("/playbooks/{pb_id}", status_code=204, response_model=None)
def delete_playbook(
    pb_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    if session_role(request, Settings()) != "admin":
        raise HTTPException(403, detail="admin role required")
    p = session.get(Playbook, pb_id)
    if not p:
        raise HTTPException(404)
    session.delete(p)
    session.commit()
    write_audit(session, "soar.delete", actor(request), target=str(pb_id), ip=client_ip(request))


@router.post("/playbooks/{pb_id}/test")
def test_playbook(
    pb_id: int,
    payload: TestPayload,
    session: Session = Depends(get_session),
) -> dict:
    """Dry-run condition matching against a sample alert dict (no actions run)."""
    from app.soar.engine import matches_conditions
    p = session.get(Playbook, pb_id)
    if not p:
        raise HTTPException(404)
    # Build a minimal Alert-like object from the dict
    from unittest.mock import MagicMock
    alert = MagicMock()
    for k, v in payload.alert.items():
        setattr(alert, k, v)
    # Ensure raw is accessible
    alert.raw = payload.alert.get("raw") or {}
    matched = matches_conditions(alert, p.conditions or [])
    return {"matched": matched, "conditions": p.conditions}


@router.get("/runs")
def list_runs(
    playbook_id: int | None = None,
    alert_id: int | None = None,
    limit: int = 100,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(PlaybookRun).order_by(PlaybookRun.triggered_at.desc()).limit(limit)
    if playbook_id:
        q = q.where(PlaybookRun.playbook_id == playbook_id)
    if alert_id:
        q = q.where(PlaybookRun.alert_id == alert_id)
    rows = session.execute(q).scalars().all()
    return [_run_dict(r) for r in rows]
