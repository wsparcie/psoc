"""Pi-hole / AdGuard stats API.

GET  /pihole/stats        — live query stats + block rate
POST /pihole/scan         — snapshot + alert if block rate drops sharply
GET  /pihole/snapshots    — stored snapshots
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import DnsStatsSnapshot
from app.security import actor, client_ip
from app.pihole.client import fetch_dns_stats

router = APIRouter(prefix="/pihole", tags=["pihole"])

_LOW_BLOCK_THRESHOLD = float(os.environ.get("PIHOLE_LOW_BLOCK_ALERT", "1.0"))


@router.get("/stats")
def stats() -> dict:
    try:
        s = fetch_dns_stats()
        return {"source": s.source, "total_queries": s.total_queries,
                "blocked_queries": s.blocked_queries, "block_percent": s.block_percent,
                "unique_domains": s.unique_domains, "top_blocked": s.top_blocked}
    except RuntimeError as exc:
        return {"error": str(exc)}


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    try:
        s = fetch_dns_stats()
    except RuntimeError as exc:
        return {"error": str(exc)}

    now = datetime.now(timezone.utc)
    snap = DnsStatsSnapshot(
        source=s.source,
        total_queries=s.total_queries,
        blocked_queries=s.blocked_queries,
        block_percent=s.block_percent,
        captured_at=now,
    )
    session.add(snap)

    if s.block_percent < _LOW_BLOCK_THRESHOLD and s.total_queries > 100:
        ingest_alert(session, {
            "type": "PIHOLE-01",
            "severity": "low",
            "source": "pihole",
            "message": f"DNS block rate unusually low: {s.block_percent:.1f}% ({s.source})",
            "raw": {"block_percent": s.block_percent, "total": s.total_queries},
        })

    session.commit()
    write_audit(session, "pihole.scan", actor(request),
                detail={"source": s.source, "block_percent": s.block_percent},
                ip=client_ip(request))
    return {"source": s.source, "total_queries": s.total_queries,
            "blocked_queries": s.blocked_queries, "block_percent": s.block_percent}


@router.get("/snapshots")
def list_snapshots(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(DnsStatsSnapshot).order_by(DnsStatsSnapshot.captured_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "source": r.source, "total_queries": r.total_queries,
             "blocked_queries": r.blocked_queries, "block_percent": r.block_percent,
             "captured_at": r.captured_at.isoformat() if r.captured_at else None}
            for r in rows]
