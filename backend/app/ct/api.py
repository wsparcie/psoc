"""Certificate Transparency monitoring API.

Endpoints:
  POST /ct/scan      — scan one or more domains (operator+)
                       scope-checks each domain; never contacts external
                       services for domains outside scope
  GET  /ct/alerts    — list CT-sourced alerts from the SOC alert table
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.soc.alerts import ingest
from app.ct.monitor import scan_domain

router = APIRouter(prefix="/ct", tags=["ct"])


class ScanPayload(BaseModel):
    domains: list[str]
    owned_domains: list[str] | None = None   # defaults to same as domains
    threshold: float = 0.60


@router.post("/scan")
def scan(
    payload: ScanPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if not payload.domains:
        raise HTTPException(422, detail="domains required")
    if len(payload.domains) > 20:
        raise HTTPException(422, detail="max 20 domains per request")

    scope = policy_from_session(session)
    # Validate all domains are in scope before making any external request
    out_of_scope = [d for d in payload.domains if not scope.check(d)]
    if out_of_scope:
        raise HTTPException(403, detail=f"out of scope: {out_of_scope}")

    owned = payload.owned_domains or payload.domains
    all_findings: list[dict] = []
    errors: list[str] = []

    for domain in payload.domains:
        findings = scan_domain(domain, owned, scope)
        for f in findings:
            if "error" in f:
                errors.append(f["error"])
            else:
                all_findings.append(f)

    ingested = 0
    if all_findings:
        ingested = ingest(session, all_findings)
        session.commit()

    write_audit(
        session, "ct.scan", actor(request),
        detail={"domains": payload.domains, "findings": len(all_findings), "ingested": ingested},
        ip=client_ip(request),
    )
    return {
        "scanned": len(payload.domains),
        "findings": len(all_findings),
        "ingested": ingested,
        "errors": errors,
    }


@router.get("/alerts")
def ct_alerts(
    limit: int = 200,
    session: Session = Depends(get_session),
) -> list[dict]:
    rows = session.execute(
        select(Alert).where(Alert.source == "ct_monitor").order_by(Alert.id.desc()).limit(limit)
    ).scalars().all()
    return [
        {
            "id": a.id,
            "title": a.title,
            "severity": a.severity.value,
            "event_time": a.event_time.isoformat() if a.event_time else None,
            "external_id": a.external_id,
        }
        for a in rows
    ]
