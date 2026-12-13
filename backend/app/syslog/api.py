"""Syslog API and startup integration.

GET  /syslog/messages        — stored syslog messages
POST /syslog/ingest          — HTTP ingestion endpoint (for forwarding)
GET  /syslog/summary         — counts by severity
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import SyslogEntry
from app.syslog.receiver import parse_syslog

router = APIRouter(prefix="/syslog", tags=["syslog"])

# Severities <= this number get ingested as alerts (0=emerg .. 3=err)
_ALERT_SEVERITY_THRESHOLD = 3


def _store_and_alert(session: Session, msg) -> None:
    entry = SyslogEntry(
        facility=msg.facility,
        severity=msg.severity,
        severity_num=msg.severity_num,
        hostname=msg.hostname,
        message=msg.message[:1024],
        source_ip=msg.source_ip,
        received_at=msg.received_at,
    )
    session.add(entry)
    if msg.severity_num <= _ALERT_SEVERITY_THRESHOLD:
        from app.soc.alerts import ingest as ingest_alert
        sev_map = {0: "critical", 1: "critical", 2: "high", 3: "high"}
        ingest_alert(session, {
            "type": "SYSLOG-01",
            "severity": sev_map.get(msg.severity_num, "medium"),
            "source": "syslog",
            "message": f"[{msg.facility}.{msg.severity}] {msg.hostname}: {msg.message[:200]}",
            "raw": {"hostname": msg.hostname, "facility": msg.facility,
                    "severity": msg.severity, "source_ip": msg.source_ip},
        })


class HttpSyslogPayload(BaseModel):
    raw: str
    source_ip: str = ""


@router.post("/ingest", status_code=204, response_model=None)
def ingest_http(payload: HttpSyslogPayload,
                session: Session = Depends(get_session)) -> None:
    msg = parse_syslog(payload.raw.encode("utf-8", errors="replace"),
                       source_ip=payload.source_ip)
    _store_and_alert(session, msg)
    session.commit()


@router.get("/messages")
def list_messages(limit: int = 500, severity_max: int = 7,
                  session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(SyslogEntry)
        .where(SyslogEntry.severity_num <= severity_max)
        .order_by(SyslogEntry.received_at.desc())
        .limit(limit)
    ).scalars().all()
    return [{"id": r.id, "facility": r.facility, "severity": r.severity,
             "hostname": r.hostname, "message": r.message,
             "source_ip": r.source_ip,
             "received_at": r.received_at.isoformat() if r.received_at else None}
            for r in rows]


@router.get("/summary")
def summary(session: Session = Depends(get_session)) -> dict:
    from sqlalchemy import func
    rows = session.execute(
        select(SyslogEntry.severity, func.count().label("n"))
        .group_by(SyslogEntry.severity)
    ).all()
    return {"by_severity": {r.severity: r.n for r in rows}}
