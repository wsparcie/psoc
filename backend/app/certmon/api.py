"""TLS certificate expiry monitoring API.

GET    /certmon/endpoints              — list tracked TLS endpoints
POST   /certmon/endpoints              — add endpoint (scope-checked)
DELETE /certmon/endpoints/{id}         — remove
POST   /certmon/endpoints/{id}/check   — check now
POST   /certmon/scan                   — check all; alert on expiry < threshold
GET    /certmon/results                — latest cert check results
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import TlsEndpoint, TlsCheckResult
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.certmon.checker import check_cert

router = APIRouter(prefix="/certmon", tags=["certmon"])

_DEFAULT_WARN_DAYS = 30


def _warn_days() -> int:
    return int(os.environ.get("CERT_WARN_DAYS", _DEFAULT_WARN_DAYS))


def _run_check(endpoint: TlsEndpoint, session: Session) -> dict:
    info = check_cert(endpoint.host, endpoint.port or 443)
    result = TlsCheckResult(
        endpoint_id=endpoint.id,
        host=endpoint.host,
        port=endpoint.port or 443,
        subject_cn=info.subject_cn,
        issuer=info.issuer,
        not_after=info.not_after,
        not_before=info.not_before,
        days_remaining=info.days_remaining,
        expired=info.expired,
        san=info.san,
        error=info.error,
        checked_at=datetime.now(timezone.utc),
    )
    session.add(result)
    endpoint.last_checked_at = datetime.now(timezone.utc)
    endpoint.last_days_remaining = info.days_remaining
    return info.__dict__


class AddEndpointPayload(BaseModel):
    host: str
    port: int = 443
    label: str | None = None


@router.get("/endpoints")
def list_endpoints(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(TlsEndpoint).order_by(TlsEndpoint.host)).scalars().all()
    return [{"id": r.id, "host": r.host, "port": r.port, "label": r.label,
             "last_days_remaining": r.last_days_remaining,
             "last_checked_at": r.last_checked_at.isoformat() if r.last_checked_at else None}
            for r in rows]


@router.post("/endpoints", status_code=201)
def add_endpoint(
    payload: AddEndpointPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    scope = policy_from_session(session)
    scope.check(payload.host)
    ep = TlsEndpoint(host=payload.host, port=payload.port, label=payload.label)
    session.add(ep)
    session.commit()
    session.refresh(ep)
    write_audit(session, "certmon.endpoint.add", actor(request),
                target=f"{payload.host}:{payload.port}", ip=client_ip(request))
    return {"id": ep.id, "host": ep.host, "port": ep.port}


@router.delete("/endpoints/{ep_id}", status_code=204, response_model=None)
def delete_endpoint(ep_id: int, request: Request, session: Session = Depends(get_session)) -> None:
    ep = session.get(TlsEndpoint, ep_id)
    if not ep:
        raise HTTPException(404)
    session.delete(ep)
    session.commit()
    write_audit(session, "certmon.endpoint.delete", actor(request),
                target=str(ep_id), ip=client_ip(request))


@router.post("/endpoints/{ep_id}/check")
def check_endpoint(ep_id: int, session: Session = Depends(get_session)) -> dict:
    ep = session.get(TlsEndpoint, ep_id)
    if not ep:
        raise HTTPException(404)
    result = _run_check(ep, session)
    session.commit()
    return result


@router.post("/scan")
def scan_all(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    warn = _warn_days()
    rows = session.execute(select(TlsEndpoint)).scalars().all()
    alerted = 0
    for ep in rows:
        info_dict = _run_check(ep, session)
        days = info_dict.get("days_remaining")
        if info_dict.get("error"):
            continue
        if info_dict.get("expired") or (days is not None and days <= warn):
            msg = (f"Certificate {'EXPIRED' if info_dict['expired'] else f'expires in {days}d'}: "
                   f"{ep.host}:{ep.port or 443}")
            ingest_alert(session, {
                "type": "CERT-01",
                "severity": "high" if info_dict["expired"] else "medium",
                "source": "certmon",
                "message": msg,
                "raw": {"host": ep.host, "port": ep.port, "days_remaining": days},
            })
            alerted += 1
    session.commit()
    write_audit(session, "certmon.scan", actor(request),
                detail={"endpoints": len(rows), "alerted": alerted}, ip=client_ip(request))
    return {"endpoints_checked": len(rows), "alerts_raised": alerted}


@router.get("/results")
def list_results(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(TlsCheckResult).order_by(TlsCheckResult.checked_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "host": r.host, "port": r.port, "subject_cn": r.subject_cn,
             "days_remaining": r.days_remaining, "expired": r.expired,
             "error": r.error,
             "checked_at": r.checked_at.isoformat() if r.checked_at else None}
            for r in rows]
