"""UEBA API.

GET  /ueba/profiles          — list all behavioral profiles
GET  /ueba/profiles/{key}    — get one profile by subject_key
POST /ueba/profiles/rebuild  — rebuild all profiles from alert history (operator+)
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert, UEBAProfile
from app.security import actor, client_ip
from app.ueba.profile import build_profile

router = APIRouter(prefix="/ueba", tags=["ueba"])


def _profile_dict(p: UEBAProfile) -> dict:
    return {
        "subject_key": p.subject_key,
        "event_count": (p.profile or {}).get("event_count", 0),
        "source_ips": (p.profile or {}).get("source_ips", []),
        "countries": (p.profile or {}).get("countries", []),
        "hour_counts": (p.profile or {}).get("hour_counts", [0] * 24),
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


@router.get("/profiles")
def list_profiles(
    limit: int = 200,
    session: Session = Depends(get_session),
) -> list[dict]:
    rows = session.execute(
        select(UEBAProfile).order_by(UEBAProfile.subject_key).limit(limit)
    ).scalars().all()
    return [_profile_dict(r) for r in rows]


@router.get("/profiles/{subject_key:path}")
def get_profile(subject_key: str, session: Session = Depends(get_session)) -> dict:
    p = session.execute(
        select(UEBAProfile).where(UEBAProfile.subject_key == subject_key)
    ).scalar_one_or_none()
    if not p:
        from fastapi import HTTPException
        raise HTTPException(404, detail="profile not found")
    return _profile_dict(p)


@router.post("/profiles/rebuild")
def rebuild_profiles(
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    """Rebuild all UEBA profiles from the last 90 days of alerts."""
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)

    alerts = session.execute(
        select(Alert).where(Alert.ingested_at >= cutoff)
    ).scalars().all()

    # Group by host (source_ip as subject key)
    groups: dict[str, list[dict]] = {}
    for a in alerts:
        key = a.host or a.source_ip
        if not key:
            continue
        groups.setdefault(key, []).append({
            "source_ip": a.source_ip,
            "event_time": a.event_time.isoformat() if a.event_time else None,
        })

    updated = 0
    for key, events in groups.items():
        profile_data = build_profile(events)
        existing = session.execute(
            select(UEBAProfile).where(UEBAProfile.subject_key == key)
        ).scalar_one_or_none()
        if existing:
            existing.profile = profile_data
            existing.updated_at = datetime.now(timezone.utc)
        else:
            session.add(UEBAProfile(
                subject_key=key,
                profile=profile_data,
                updated_at=datetime.now(timezone.utc),
            ))
        updated += 1

    session.commit()
    write_audit(session, "ueba.rebuild", actor(request),
                detail={"profiles": updated}, ip=client_ip(request))
    return {"rebuilt": updated}
