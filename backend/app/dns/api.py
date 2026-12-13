"""Passive DNS API.

GET    /dns/records              — list tracked domains with last-known IPs
POST   /dns/records              — add a domain to track
DELETE /dns/records/{id}         — remove
POST   /dns/records/{id}/check   — resolve now and record if changed
POST   /dns/scan                 — check all tracked domains
GET    /dns/changes              — list detected changes
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import DNSRecord, DNSChange
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.dns.passive import detect_changes

router = APIRouter(prefix="/dns", tags=["dns"])


class AddDomainPayload(BaseModel):
    domain: str


@router.get("/records")
def list_records(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(DNSRecord).order_by(DNSRecord.domain)).scalars().all()
    return [{"id": r.id, "domain": r.domain, "last_ips": r.last_ips,
             "last_checked_at": r.last_checked_at.isoformat() if r.last_checked_at else None}
            for r in rows]


@router.post("/records", status_code=201)
def add_record(
    payload: AddDomainPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    scope = policy_from_session(session)
    scope.check(payload.domain)
    r = DNSRecord(domain=payload.domain, last_ips=[], last_checked_at=None)
    session.add(r)
    session.commit()
    session.refresh(r)
    write_audit(session, "dns.record.add", actor(request), target=payload.domain, ip=client_ip(request))
    return {"id": r.id, "domain": r.domain}


@router.delete("/records/{rec_id}", status_code=204, response_model=None)
def delete_record(rec_id: int, request: Request, session: Session = Depends(get_session)) -> None:
    r = session.get(DNSRecord, rec_id)
    if not r:
        raise HTTPException(404)
    session.delete(r)
    session.commit()
    write_audit(session, "dns.record.delete", actor(request), target=str(rec_id), ip=client_ip(request))


@router.post("/records/{rec_id}/check")
def check_record(rec_id: int, session: Session = Depends(get_session)) -> dict:
    r = session.get(DNSRecord, rec_id)
    if not r:
        raise HTTPException(404)
    result = detect_changes(r.domain, r.last_ips or [])
    if result["changed"]:
        chg = DNSChange(
            domain=r.domain,
            added_ips=result["added"],
            removed_ips=result["removed"],
            detected_at=datetime.now(timezone.utc),
        )
        session.add(chg)
    r.last_ips = result["current_ips"]
    r.last_checked_at = datetime.now(timezone.utc)
    session.commit()
    return result


@router.post("/scan")
def scan_all(request: Request, session: Session = Depends(get_session)) -> dict:
    rows = session.execute(select(DNSRecord)).scalars().all()
    changes = 0
    for r in rows:
        result = detect_changes(r.domain, r.last_ips or [])
        if result["changed"]:
            chg = DNSChange(
                domain=r.domain,
                added_ips=result["added"],
                removed_ips=result["removed"],
                detected_at=datetime.now(timezone.utc),
            )
            session.add(chg)
            changes += 1
        r.last_ips = result["current_ips"]
        r.last_checked_at = datetime.now(timezone.utc)
    session.commit()
    write_audit(session, "dns.scan", actor(request),
                detail={"domains": len(rows), "changes": changes}, ip=client_ip(request))
    return {"domains_checked": len(rows), "changes_detected": changes}


@router.get("/changes")
def list_changes(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(DNSChange).order_by(DNSChange.detected_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "domain": r.domain, "added_ips": r.added_ips,
             "removed_ips": r.removed_ips,
             "detected_at": r.detected_at.isoformat() if r.detected_at else None}
            for r in rows]
