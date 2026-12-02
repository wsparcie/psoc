"""HTTP API for the job queue: enqueue, inspect, cancel and live logs."""

import json
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import service
from app.jobs.service import TERMINAL, UnknownTool
from app.jobs.tools import ToolPreconditionError
from app.models import Job, JobLog
from app.scope import OutOfScope
from app.security import actor, client_ip

router = APIRouter(prefix="/jobs", tags=["jobs"])


class JobIn(BaseModel):
    tool: str
    target: str
    params: dict = Field(default_factory=dict)
    timeout_seconds: int = Field(default=300, ge=1, le=86400)


def _job_dict(job: Job) -> dict:
    return {
        "id": job.id,
        "tool": job.tool,
        "target": job.target,
        "params": job.params,
        "status": job.status.value,
        "timeout_seconds": job.timeout_seconds,
        "cancel_requested": job.cancel_requested,
        "error": job.error,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


def _log_dict(entry: JobLog) -> dict:
    return {
        "id": entry.id,
        "stream": entry.stream,
        "message": entry.message,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


@router.post("", status_code=http_status.HTTP_201_CREATED)
def create_job(
    payload: JobIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    try:
        job = service.enqueue(
            session,
            tool=payload.tool,
            target=payload.target,
            params=payload.params,
            timeout_seconds=payload.timeout_seconds,
            actor=actor(request),
            ip=client_ip(request),
            tools=request.app.state.tools,
        )
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    except UnknownTool as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST, detail=f"unknown tool: {exc}"
        ) from exc
    except ToolPreconditionError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT, detail=str(exc)
        ) from exc
    return _job_dict(job)


@router.get("")
def list_jobs(
    status: str | None = None,
    session: Session = Depends(get_session),
) -> list[dict]:
    statement = select(Job).order_by(Job.id.desc())
    if status is not None:
        statement = statement.where(Job.status == status)
    jobs = session.execute(statement).scalars().all()
    return [_job_dict(job) for job in jobs]


@router.get("/{job_id}")
def get_job(job_id: int, session: Session = Depends(get_session)) -> dict:
    job = session.get(Job, job_id)
    if job is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return _job_dict(job)


@router.get("/{job_id}/logs")
def get_logs(job_id: int, session: Session = Depends(get_session)) -> list[dict]:
    if session.get(Job, job_id) is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    logs = (
        session.execute(
            select(JobLog).where(JobLog.job_id == job_id).order_by(JobLog.id)
        )
        .scalars()
        .all()
    )
    return [_log_dict(entry) for entry in logs]


@router.get("/{job_id}/events")
def stream_events(job_id: int, request: Request) -> StreamingResponse:
    factory = request.app.state.session_factory
    with factory() as session:
        if session.get(Job, job_id) is None:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
            )

    def generate():
        last_id = 0
        with factory() as session:
            while True:
                entries = (
                    session.execute(
                        select(JobLog)
                        .where(JobLog.job_id == job_id, JobLog.id > last_id)
                        .order_by(JobLog.id)
                    )
                    .scalars()
                    .all()
                )
                for entry in entries:
                    last_id = entry.id
                    data = json.dumps(
                        {"stream": entry.stream, "message": entry.message}
                    )
                    yield f"id: {entry.id}\nevent: log\ndata: {data}\n\n"

                session.expire_all()
                job = session.get(Job, job_id)
                if job is None or job.status in TERMINAL:
                    status_value = job.status.value if job else "gone"
                    yield f"event: done\ndata: {json.dumps({'status': status_value})}\n\n"
                    return
                time.sleep(0.5)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache"},
    )


@router.post("/{job_id}/cancel")
def cancel_job(
    job_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    job = service.cancel(
        session, job_id, actor=actor(request), ip=client_ip(request)
    )
    if job is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return _job_dict(job)
