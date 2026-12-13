"""Backup staleness tracker API.

GET    /backup/jobs              — list configured backup jobs
POST   /backup/jobs              — add job
DELETE /backup/jobs/{id}         — remove
POST   /backup/jobs/{id}/check   — check now
POST   /backup/scan              — check all; alert on stale
GET    /backup/results           — latest check results
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import BackupJob, BackupResult
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.backup.checker import check_file_probe, check_http_probe, check_restic_probe

router = APIRouter(prefix="/backup", tags=["backup"])


class JobPayload(BaseModel):
    name: str
    probe_type: str   # file, http, restic
    target: str       # path, URL, or restic repo
    max_age_hours: float = 25.0


def _run_check(job: BackupJob) -> BackupResult:
    if job.probe_type == "file":
        s = check_file_probe(job.name, job.target, job.max_age_hours)
    elif job.probe_type == "http":
        s = check_http_probe(job.name, job.target, job.max_age_hours)
    elif job.probe_type == "restic":
        s = check_restic_probe(job.name, job.target, job.max_age_hours)
    else:
        s = None
    if s is None:
        from app.backup.checker import BackupStatus
        s = BackupStatus(name=job.name, probe_type=job.probe_type,
                         last_backup_at=None, age_hours=None, stale=True,
                         error=f"unknown probe_type: {job.probe_type}")
    return BackupResult(
        job_id=job.id,
        name=job.name,
        probe_type=job.probe_type,
        last_backup_at=s.last_backup_at,
        age_hours=s.age_hours,
        stale=s.stale,
        error=s.error,
        checked_at=datetime.now(timezone.utc),
    )


@router.get("/jobs")
def list_jobs(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(BackupJob).order_by(BackupJob.name)).scalars().all()
    return [{"id": r.id, "name": r.name, "probe_type": r.probe_type,
             "target": r.target, "max_age_hours": r.max_age_hours}
            for r in rows]


@router.post("/jobs", status_code=201)
def add_job(payload: JobPayload, request: Request,
            session: Session = Depends(get_session)) -> dict:
    j = BackupJob(name=payload.name, probe_type=payload.probe_type,
                  target=payload.target, max_age_hours=payload.max_age_hours)
    session.add(j)
    session.commit()
    session.refresh(j)
    write_audit(session, "backup.job.add", actor(request), target=payload.name,
                ip=client_ip(request))
    return {"id": j.id, "name": j.name}


@router.delete("/jobs/{job_id}", status_code=204, response_model=None)
def delete_job(job_id: int, request: Request,
               session: Session = Depends(get_session)) -> None:
    j = session.get(BackupJob, job_id)
    if not j:
        raise HTTPException(404)
    session.delete(j)
    session.commit()
    write_audit(session, "backup.job.delete", actor(request), target=str(job_id),
                ip=client_ip(request))


@router.post("/jobs/{job_id}/check")
def check_job(job_id: int, session: Session = Depends(get_session)) -> dict:
    j = session.get(BackupJob, job_id)
    if not j:
        raise HTTPException(404)
    result = _run_check(j)
    session.add(result)
    session.commit()
    return {"stale": result.stale, "age_hours": result.age_hours, "error": result.error,
            "last_backup_at": result.last_backup_at.isoformat() if result.last_backup_at else None}


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    jobs = session.execute(select(BackupJob)).scalars().all()
    stale_count = 0
    for j in jobs:
        result = _run_check(j)
        session.add(result)
        if result.stale:
            age_str = f"{result.age_hours:.1f}h ago" if result.age_hours else "unknown"
            ingest_alert(session, {
                "type": "BACKUP-01",
                "severity": "high",
                "source": "backup",
                "message": f"Backup stale: {j.name} — last seen {age_str}",
                "raw": {"job": j.name, "probe_type": j.probe_type,
                        "age_hours": result.age_hours, "error": result.error},
            })
            stale_count += 1
    session.commit()
    write_audit(session, "backup.scan", actor(request),
                detail={"jobs": len(jobs), "stale": stale_count}, ip=client_ip(request))
    return {"jobs_checked": len(jobs), "stale": stale_count}


@router.get("/results")
def list_results(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(BackupResult).order_by(BackupResult.checked_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "name": r.name, "probe_type": r.probe_type,
             "stale": r.stale, "age_hours": r.age_hours, "error": r.error,
             "last_backup_at": r.last_backup_at.isoformat() if r.last_backup_at else None,
             "checked_at": r.checked_at.isoformat() if r.checked_at else None}
            for r in rows]
