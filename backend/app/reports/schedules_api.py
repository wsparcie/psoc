"""CRUD for report schedules and the delivery log."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import ReportRun, ReportSchedule
from app.reports.scheduler import FORMATS, run_schedule
from app.security import actor, client_ip

router = APIRouter(prefix="/report-schedules", tags=["reports"])
runs_router = APIRouter(prefix="/report-runs", tags=["reports"])


class ScheduleIn(BaseModel):
    name: str = "Findings report"
    format: str = "markdown"
    recipients: list[str]
    interval_seconds: int = Field(default=86400, ge=60)


def _schedule_dict(schedule: ReportSchedule) -> dict:
    return {
        "id": schedule.id,
        "name": schedule.name,
        "format": schedule.format,
        "recipients": schedule.recipients,
        "interval_seconds": schedule.interval_seconds,
        "enabled": schedule.enabled,
        "last_run_at": schedule.last_run_at.isoformat()
        if schedule.last_run_at
        else None,
        "created_at": schedule.created_at.isoformat() if schedule.created_at else None,
    }


def _run_dict(run: ReportRun) -> dict:
    return {
        "id": run.id,
        "schedule_id": run.schedule_id,
        "format": run.format,
        "recipients": run.recipients,
        "status": run.status,
        "error": run.error,
        "sent_at": run.sent_at.isoformat() if run.sent_at else None,
    }


def _clean_recipients(recipients: list[str]) -> list[str]:
    cleaned = [item.strip() for item in recipients if item and item.strip()]
    if not cleaned:
        raise HTTPException(
            status_code=422, detail="at least one recipient is required"
        )
    return cleaned


@router.get("")
def list_schedules(session: Session = Depends(get_session)) -> list[dict]:
    rows = (
        session.execute(select(ReportSchedule).order_by(ReportSchedule.id))
        .scalars()
        .all()
    )
    return [_schedule_dict(row) for row in rows]


@router.post("", status_code=http_status.HTTP_201_CREATED)
def create_schedule(
    payload: ScheduleIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    name = payload.name.strip() or "Findings report"
    if payload.format not in FORMATS:
        raise HTTPException(
            status_code=422, detail=f"format must be one of {sorted(FORMATS)}"
        )
    recipients = _clean_recipients(payload.recipients)
    schedule = ReportSchedule(
        name=name[:64],
        format=payload.format,
        recipients=recipients,
        interval_seconds=payload.interval_seconds,
    )
    session.add(schedule)
    write_audit(
        session,
        "report_schedule.create",
        actor(request),
        target=name,
        detail={"format": payload.format, "recipients": recipients},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(schedule)
    return _schedule_dict(schedule)


@router.delete("/{schedule_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def delete_schedule(
    schedule_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    schedule = session.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    write_audit(
        session,
        "report_schedule.delete",
        actor(request),
        target=schedule.name,
        detail={"id": schedule.id},
        ip=client_ip(request),
    )
    session.delete(schedule)
    session.commit()


@router.post("/{schedule_id}/run")
def run_now(
    schedule_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    schedule = session.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    mailer = getattr(request.app.state, "mailer", None)
    if mailer is None or not mailer.configured:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SMTP is not configured",
        )
    run = run_schedule(session, schedule, mailer, datetime.now(timezone.utc))
    write_audit(
        session,
        "report_schedule.run",
        actor(request),
        target=schedule.name,
        detail={"run_id": run.id, "status": run.status},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(run)
    return _run_dict(run)


@runs_router.get("")
def list_runs(session: Session = Depends(get_session)) -> list[dict]:
    rows = (
        session.execute(select(ReportRun).order_by(ReportRun.id.desc()).limit(100))
        .scalars()
        .all()
    )
    return [_run_dict(row) for row in rows]
