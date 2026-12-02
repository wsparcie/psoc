"""Pipeline run endpoint and schedule CRUD."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.jobs.pipeline import make_executor, run_pipeline
from app.models import Schedule
from app.scope import OutOfScope
from app.scope_store import policy_from_session
from app.security import actor, client_ip

router = APIRouter(tags=["pipeline"])


class PipelineIn(BaseModel):
    seed: str


class ScheduleIn(BaseModel):
    seed: str
    interval_seconds: int = Field(default=86400, ge=60)


def _schedule_dict(schedule: Schedule) -> dict:
    return {
        "id": schedule.id,
        "seed": schedule.seed,
        "interval_seconds": schedule.interval_seconds,
        "enabled": schedule.enabled,
        "last_run_at": schedule.last_run_at.isoformat()
        if schedule.last_run_at
        else None,
        "created_at": schedule.created_at.isoformat()
        if schedule.created_at
        else None,
    }


@router.post("/pipeline/run")
def run_pipeline_endpoint(
    payload: PipelineIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    try:
        policy_from_session(session).check(payload.seed)
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc

    write_audit(
        session,
        "pipeline.run",
        actor(request),
        target=payload.seed,
        ip=client_ip(request),
    )
    session.commit()

    executor = make_executor(
        request.app.state.session_factory, tools=request.app.state.tools
    )
    result = run_pipeline(
        request.app.state.session_factory, payload.seed, executor
    )
    return result.as_dict()


@router.get("/schedules")
def list_schedules(session: Session = Depends(get_session)) -> list[dict]:
    schedules = (
        session.execute(select(Schedule).order_by(Schedule.id)).scalars().all()
    )
    return [_schedule_dict(s) for s in schedules]


@router.post("/schedules", status_code=http_status.HTTP_201_CREATED)
def create_schedule(
    payload: ScheduleIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    try:
        seed = policy_from_session(session).check(payload.seed)
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc

    schedule = Schedule(seed=seed, interval_seconds=payload.interval_seconds)
    session.add(schedule)
    write_audit(
        session,
        "schedule.create",
        actor(request),
        target=seed,
        detail={"interval_seconds": payload.interval_seconds},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(schedule)
    return _schedule_dict(schedule)


@router.delete("/schedules/{schedule_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def delete_schedule(
    schedule_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    schedule = session.get(Schedule, schedule_id)
    if schedule is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    write_audit(
        session,
        "schedule.delete",
        actor(request),
        target=schedule.seed,
        detail={"id": schedule.id},
        ip=client_ip(request),
    )
    session.delete(schedule)
    session.commit()
