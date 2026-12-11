"""HTTP API for the bounded planning loop. Each step needs human approval."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.planner import (
    ApprovalRequired,
    PlanError,
    advance,
    approve_step,
    create_run,
    stop,
)
from app.audit import write_audit
from app.db import get_session
from app.models import PlanRun, PlanStep
from app.scope import OutOfScope
from app.security import actor, client_ip

router = APIRouter(prefix="/plans", tags=["planner"])


class PlanIn(BaseModel):
    target: str
    goal: str | None = None
    max_steps: int = Field(default=6, ge=1, le=10)


def _step_dict(step: PlanStep) -> dict:
    return {
        "id": step.id,
        "position": step.position,
        "tool": step.tool,
        "target": step.target,
        "rationale": step.rationale,
        "approved": step.approved,
        "executed": step.executed,
        "observation": step.observation,
        "created_at": step.created_at.isoformat() if step.created_at else None,
    }


def _run_dict(run: PlanRun) -> dict:
    return {
        "id": run.id,
        "target": run.target,
        "goal": run.goal,
        "status": run.status.value,
        "max_steps": run.max_steps,
        "steps": [_step_dict(step) for step in run.steps],
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "updated_at": run.updated_at.isoformat() if run.updated_at else None,
    }


def _load(session: Session, run_id: int) -> PlanRun:
    run = session.get(PlanRun, run_id)
    if run is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return run


@router.get("")
def list_runs(session: Session = Depends(get_session)) -> list[dict]:
    runs = session.execute(select(PlanRun).order_by(PlanRun.id.desc())).scalars().all()
    return [_run_dict(run) for run in runs]


@router.post("", status_code=http_status.HTTP_201_CREATED)
def start_run(
    payload: PlanIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    planner = getattr(request.app.state, "planner", None)
    if planner is None:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="planner is not configured",
        )
    try:
        run = create_run(
            session,
            target=payload.target,
            goal=payload.goal,
            max_steps=payload.max_steps,
            planner=planner,
        )
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    write_audit(
        session,
        "plan.create",
        actor(request),
        target=run.target,
        detail={"plan_id": run.id, "max_steps": run.max_steps},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(run)
    return _run_dict(run)


@router.get("/{run_id}")
def get_run(run_id: int, session: Session = Depends(get_session)) -> dict:
    return _run_dict(_load(session, run_id))


@router.post("/{run_id}/steps/{step_id}/approve")
def approve(
    run_id: int,
    step_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    run = _load(session, run_id)
    try:
        step = approve_step(session, run, step_id)
    except PlanError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    write_audit(
        session,
        "plan.approve",
        actor(request),
        target=run.target,
        detail={"plan_id": run.id, "step_id": step.id, "tool": step.tool},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(run)
    return _run_dict(run)


@router.post("/{run_id}/advance")
def advance_run(
    run_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    run = _load(session, run_id)
    executor = getattr(request.app.state, "planner_executor", None)
    planner = getattr(request.app.state, "planner", None)
    if executor is None or planner is None:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="planner executor is not configured",
        )
    try:
        run = advance(session, run, executor, planner)
    except ApprovalRequired as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except PlanError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    write_audit(
        session,
        "plan.advance",
        actor(request),
        target=run.target,
        detail={"plan_id": run.id, "status": run.status.value},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(run)
    return _run_dict(run)


@router.post("/{run_id}/stop")
def stop_run(
    run_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    run = stop(session, _load(session, run_id))
    write_audit(
        session,
        "plan.stop",
        actor(request),
        target=run.target,
        detail={"plan_id": run.id},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(run)
    return _run_dict(run)
