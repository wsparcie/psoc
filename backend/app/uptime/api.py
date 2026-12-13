"""Uptime monitoring API.

GET    /uptime/monitors          — list monitors
POST   /uptime/monitors          — add monitor (scope-checked)
DELETE /uptime/monitors/{id}     — remove
POST   /uptime/monitors/{id}/check — check now
POST   /uptime/scan              — check all, alert on state change to down
GET    /uptime/results           — latest check results
GET    /uptime/summary           — counts up/down/unknown
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import UptimeMonitor, UptimeResult
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.uptime.checker import run_check

router = APIRouter(prefix="/uptime", tags=["uptime"])


class MonitorPayload(BaseModel):
    name: str
    host: str
    check_type: str = "ping"
    port: int | None = None
    path: str = "/"


def _do_check(monitor: UptimeMonitor, session: Session) -> UptimeResult:
    info = run_check(monitor.check_type, monitor.host, monitor.port, monitor.path or "/")
    result = UptimeResult(
        monitor_id=monitor.id,
        host=monitor.host,
        check_type=monitor.check_type,
        up=info.up,
        latency_ms=info.latency_ms,
        status_code=info.status_code,
        error=info.error,
        checked_at=info.checked_at,
    )
    session.add(result)
    was_up = monitor.last_up
    monitor.last_up = info.up
    monitor.last_checked_at = info.checked_at
    monitor.last_latency_ms = info.latency_ms
    return result, (was_up is True and not info.up)   # (result, went_down)


@router.get("/monitors")
def list_monitors(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(UptimeMonitor).order_by(UptimeMonitor.name)).scalars().all()
    return [{"id": r.id, "name": r.name, "host": r.host, "check_type": r.check_type,
             "port": r.port, "path": r.path, "last_up": r.last_up,
             "last_latency_ms": r.last_latency_ms,
             "last_checked_at": r.last_checked_at.isoformat() if r.last_checked_at else None}
            for r in rows]


@router.post("/monitors", status_code=201)
def add_monitor(payload: MonitorPayload, request: Request,
                session: Session = Depends(get_session)) -> dict:
    scope = policy_from_session(session)
    scope.check(payload.host)
    m = UptimeMonitor(name=payload.name, host=payload.host, check_type=payload.check_type,
                      port=payload.port, path=payload.path)
    session.add(m)
    session.commit()
    session.refresh(m)
    write_audit(session, "uptime.monitor.add", actor(request), target=payload.host,
                ip=client_ip(request))
    return {"id": m.id, "name": m.name, "host": m.host}


@router.delete("/monitors/{mon_id}", status_code=204, response_model=None)
def delete_monitor(mon_id: int, request: Request,
                   session: Session = Depends(get_session)) -> None:
    m = session.get(UptimeMonitor, mon_id)
    if not m:
        raise HTTPException(404)
    session.delete(m)
    session.commit()
    write_audit(session, "uptime.monitor.delete", actor(request), target=str(mon_id),
                ip=client_ip(request))


@router.post("/monitors/{mon_id}/check")
def check_monitor(mon_id: int, session: Session = Depends(get_session)) -> dict:
    m = session.get(UptimeMonitor, mon_id)
    if not m:
        raise HTTPException(404)
    result, _ = _do_check(m, session)
    session.commit()
    return {"up": result.up, "latency_ms": result.latency_ms,
            "status_code": result.status_code, "error": result.error}


@router.post("/scan")
def scan_all(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    monitors = session.execute(select(UptimeMonitor)).scalars().all()
    down = 0
    for m in monitors:
        result, went_down = _do_check(m, session)
        if went_down:
            ingest_alert(session, {
                "type": "UPTIME-01",
                "severity": "high",
                "source": "uptime",
                "message": f"Host down: {m.name} ({m.host}) via {m.check_type}",
                "raw": {"host": m.host, "error": result.error},
            })
            down += 1
    session.commit()
    write_audit(session, "uptime.scan", actor(request),
                detail={"checked": len(monitors), "went_down": down}, ip=client_ip(request))
    return {"checked": len(monitors), "went_down": down}


@router.get("/results")
def list_results(limit: int = 500, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(UptimeResult).order_by(UptimeResult.checked_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "monitor_id": r.monitor_id, "host": r.host,
             "check_type": r.check_type, "up": r.up, "latency_ms": r.latency_ms,
             "status_code": r.status_code, "error": r.error,
             "checked_at": r.checked_at.isoformat() if r.checked_at else None}
            for r in rows]


@router.get("/summary")
def summary(session: Session = Depends(get_session)) -> dict:
    monitors = session.execute(select(UptimeMonitor)).scalars().all()
    up = sum(1 for m in monitors if m.last_up is True)
    down = sum(1 for m in monitors if m.last_up is False)
    unknown = sum(1 for m in monitors if m.last_up is None)
    return {"total": len(monitors), "up": up, "down": down, "unknown": unknown}
