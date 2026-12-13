"""WAN / internet monitor API.

GET  /wan/status        — live WAN check
POST /wan/scan          — snapshot + alert on outage or slow speed
GET  /wan/snapshots     — historical measurements
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import WanSnapshot
from app.security import actor, client_ip
from app.wan.checker import check_wan

router = APIRouter(prefix="/wan", tags=["wan"])

_MIN_DOWNLOAD_MBPS = float(os.environ.get("WAN_MIN_DOWNLOAD_MBPS", "10.0"))


@router.get("/status")
def status() -> dict:
    r = check_wan()
    return {
        "ping_targets": r.ping_targets,
        "http_up": r.http_up,
        "http_latency_ms": r.http_latency_ms,
        "download_mbps": r.download_mbps,
        "upload_mbps": r.upload_mbps,
        "speedtest_error": r.speedtest_error,
    }


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    r = check_wan()
    now = datetime.now(timezone.utc)

    all_ping_up = all(p["up"] for p in r.ping_targets)
    snap = WanSnapshot(
        ping_up=all_ping_up,
        avg_latency_ms=(
            sum(p["latency_ms"] for p in r.ping_targets if p["latency_ms"])
            / max(1, sum(1 for p in r.ping_targets if p["latency_ms"]))
        ) if any(p["latency_ms"] for p in r.ping_targets) else None,
        http_up=r.http_up,
        http_latency_ms=r.http_latency_ms,
        download_mbps=r.download_mbps,
        upload_mbps=r.upload_mbps,
        captured_at=now,
    )
    session.add(snap)
    alerted = 0

    if not all_ping_up or not r.http_up:
        down = [p["host"] for p in r.ping_targets if not p["up"]]
        ingest_alert(session, {
            "type": "WAN-01",
            "severity": "critical",
            "source": "wan",
            "message": f"WAN connectivity issue — ping failed: {down}, HTTP: {r.http_up}",
            "raw": {"ping": r.ping_targets, "http_up": r.http_up},
        })
        alerted += 1

    if r.download_mbps is not None and r.download_mbps < _MIN_DOWNLOAD_MBPS:
        ingest_alert(session, {
            "type": "WAN-02",
            "severity": "medium",
            "source": "wan",
            "message": f"WAN speed degraded: {r.download_mbps} Mbps download (threshold {_MIN_DOWNLOAD_MBPS})",
            "raw": {"download_mbps": r.download_mbps, "upload_mbps": r.upload_mbps},
        })
        alerted += 1

    session.commit()
    write_audit(session, "wan.scan", actor(request),
                detail={"ping_up": all_ping_up, "http_up": r.http_up, "alerted": alerted},
                ip=client_ip(request))
    return {"ping_up": all_ping_up, "http_up": r.http_up,
            "download_mbps": r.download_mbps, "alerted": alerted}


@router.get("/snapshots")
def list_snapshots(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(WanSnapshot).order_by(WanSnapshot.captured_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "ping_up": r.ping_up, "avg_latency_ms": r.avg_latency_ms,
             "http_up": r.http_up, "http_latency_ms": r.http_latency_ms,
             "download_mbps": r.download_mbps, "upload_mbps": r.upload_mbps,
             "captured_at": r.captured_at.isoformat() if r.captured_at else None}
            for r in rows]
