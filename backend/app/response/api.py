"""Response actions API.

Endpoints:
  GET  /response/actions          — list all actions (operator+)
  POST /response/actions          — create action in 'pending' state (operator+)
  GET  /response/actions/{id}     — get one action (operator+)
  POST /response/actions/{id}/approve  — approve (admin only)
  POST /response/actions/{id}/execute  — execute an approved action (admin only)
  POST /response/actions/{id}/revert   — revert an executed action (admin only)

Scope is enforced inside execute_action(). Every state change is audit-logged.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import ResponseAction
from app.response.actions import SUPPORTED_KINDS, ActionError, execute_action, revert_kind
from app.scope_store import policy_from_session as load_scope
from app.security import actor, client_ip, session_role

router = APIRouter(prefix="/response/actions", tags=["response"])


def _require_admin(request: Request) -> None:
    from app.config import Settings
    settings = Settings()  # reads env
    if session_role(request, settings) != "admin":
        raise HTTPException(status_code=403, detail="admin role required")


def _action_dict(a: ResponseAction) -> dict:
    return {
        "id": a.id,
        "kind": a.kind,
        "params": a.params,
        "status": a.status,
        "reason": a.reason,
        "created_by": a.created_by,
        "approved_by": a.approved_by,
        "executed_by": a.executed_by,
        "result": a.result,
        "error": a.error,
        "alert_id": a.alert_id,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "executed_at": a.executed_at.isoformat() if a.executed_at else None,
        "reverted_at": a.reverted_at.isoformat() if a.reverted_at else None,
    }


class CreatePayload(BaseModel):
    kind: str
    params: dict = {}
    reason: str = ""
    alert_id: int | None = None


@router.get("")
def list_actions(
    status: str | None = None,
    limit: int = 200,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(ResponseAction).order_by(ResponseAction.id.desc()).limit(limit)
    if status:
        q = q.where(ResponseAction.status == status)
    rows = session.execute(q).scalars().all()
    return [_action_dict(r) for r in rows]


@router.post("", status_code=201)
def create_action(
    payload: CreatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if payload.kind not in SUPPORTED_KINDS:
        raise HTTPException(status_code=422, detail=f"unsupported kind: {payload.kind}; allowed: {sorted(SUPPORTED_KINDS)}")
    action = ResponseAction(
        kind=payload.kind,
        params=payload.params,
        reason=payload.reason,
        alert_id=payload.alert_id,
        created_by=actor(request),
        status="pending",
        created_at=datetime.now(timezone.utc),
    )
    session.add(action)
    session.commit()
    session.refresh(action)
    write_audit(session, "response.create", actor(request), target=str(action.id),
                detail={"kind": action.kind, "params": action.params}, ip=client_ip(request))
    return _action_dict(action)


@router.get("/{action_id}")
def get_action(action_id: int, session: Session = Depends(get_session)) -> dict:
    action = session.get(ResponseAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="not found")
    return _action_dict(action)


@router.post("/{action_id}/approve")
def approve_action(
    action_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    _require_admin(request)
    action = session.get(ResponseAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="not found")
    if action.status != "pending":
        raise HTTPException(status_code=409, detail=f"cannot approve action in status: {action.status}")
    action.status = "approved"
    action.approved_by = actor(request)
    session.commit()
    session.refresh(action)
    write_audit(session, "response.approve", actor(request), target=str(action_id),
                detail={"kind": action.kind}, ip=client_ip(request))
    return _action_dict(action)


@router.post("/{action_id}/execute")
def execute_action_endpoint(
    action_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    _require_admin(request)
    action = session.get(ResponseAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="not found")
    if action.status != "approved":
        raise HTTPException(status_code=409, detail=f"action must be approved first (status: {action.status})")

    scope = load_scope(session)
    try:
        result = execute_action(action.kind, action.params, scope)
    except ActionError as exc:
        action.status = "failed"
        action.error = str(exc)
        action.executed_by = actor(request)
        action.executed_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(action)
        write_audit(session, "response.failed", actor(request), target=str(action_id),
                    detail={"kind": action.kind, "error": str(exc)}, ip=client_ip(request))
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    action.status = "executed"
    action.result = result
    action.executed_by = actor(request)
    action.executed_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(action)
    write_audit(session, "response.executed", actor(request), target=str(action_id),
                detail={"kind": action.kind, "result": result}, ip=client_ip(request))
    return _action_dict(action)


@router.post("/{action_id}/revert")
def revert_action_endpoint(
    action_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    _require_admin(request)
    action = session.get(ResponseAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="not found")
    if action.status != "executed":
        raise HTTPException(status_code=409, detail=f"can only revert executed actions (status: {action.status})")

    rev_kind = revert_kind(action.kind)
    scope = load_scope(session)
    try:
        result = execute_action(rev_kind, action.params, scope)
    except ActionError as exc:
        write_audit(session, "response.revert_failed", actor(request), target=str(action_id),
                    detail={"kind": rev_kind, "error": str(exc)}, ip=client_ip(request))
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    action.status = "reverted"
    action.reverted_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(action)
    write_audit(session, "response.reverted", actor(request), target=str(action_id),
                detail={"kind": rev_kind, "result": result}, ip=client_ip(request))
    return _action_dict(action)
