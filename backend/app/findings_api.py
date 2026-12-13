"""Findings API: import with deduplication, listing, detail and status history."""

import hashlib

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi import status as http_status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.findings_store import upsert_finding
from app.models import (
    Asset,
    AssetKind,
    Finding,
    FindingHistory,
    FindingStatus,
    Severity,
)
from app.security import actor, client_ip

router = APIRouter(prefix="/findings", tags=["findings"])


class AssetRef(BaseModel):
    kind: AssetKind
    value: str


class FindingImport(BaseModel):
    fingerprint: str | None = None
    asset_id: int | None = None
    asset: AssetRef | None = None
    title: str
    severity: Severity = Severity.info
    cve: str | None = None
    epss: float | None = None
    kev: bool = False
    location: str | None = None
    reproduction: str | None = None
    impact: str | None = None
    remediation: str | None = None


class StatusChange(BaseModel):
    status: FindingStatus
    note: str | None = None


def _asset_dict(asset: Asset) -> dict:
    return {
        "id": asset.id,
        "kind": asset.kind.value,
        "value": asset.value,
        "technologies": asset.technologies,
    }


def _history_dict(entry: FindingHistory) -> dict:
    return {
        "id": entry.id,
        "old_status": entry.old_status.value if entry.old_status else None,
        "new_status": entry.new_status.value,
        "note": entry.note,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def _finding_dict(finding: Finding, include_history: bool = False) -> dict:
    data = {
        "id": finding.id,
        "fingerprint": finding.fingerprint,
        "asset_id": finding.asset_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "cve": finding.cve,
        "epss": finding.epss,
        "kev": finding.kev,
        "location": finding.location,
        "reproduction": finding.reproduction,
        "impact": finding.impact,
        "remediation": finding.remediation,
        "status": finding.status.value,
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
        "updated_at": finding.updated_at.isoformat() if finding.updated_at else None,
        "asset": _asset_dict(finding.asset) if finding.asset else None,
    }
    if include_history:
        data["history"] = [_history_dict(e) for e in finding.history]
    return data


def _fingerprint(payload: FindingImport, asset_kind: str, asset_value: str) -> str:
    if payload.fingerprint:
        return payload.fingerprint[:64]
    parts = [
        asset_kind,
        asset_value,
        payload.title,
        payload.location or "",
        payload.cve or "",
    ]
    return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()


def _resolve_asset(session: Session, payload: FindingImport) -> tuple[Asset | None, str, str]:
    if payload.asset_id is not None:
        asset = session.get(Asset, payload.asset_id)
        if asset is None:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND, detail="asset not found"
            )
        return asset, asset.kind.value, asset.value
    if payload.asset is not None:
        asset = session.execute(
            select(Asset).where(
                Asset.kind == payload.asset.kind, Asset.value == payload.asset.value
            )
        ).scalar_one_or_none()
        if asset is None:
            asset = Asset(kind=payload.asset.kind, value=payload.asset.value)
            session.add(asset)
            session.flush()
        return asset, asset.kind.value, asset.value
    return None, "", ""


@router.get("")
def list_findings(
    severity: Severity | None = None,
    status: FindingStatus | None = None,
    asset_id: int | None = None,
    cve: str | None = None,
    kev: bool | None = None,
    q: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_session),
) -> list[dict]:
    statement = select(Finding)
    if severity is not None:
        statement = statement.where(Finding.severity == severity)
    if status is not None:
        statement = statement.where(Finding.status == status)
    if asset_id is not None:
        statement = statement.where(Finding.asset_id == asset_id)
    if cve is not None:
        statement = statement.where(Finding.cve == cve)
    if kev is not None:
        statement = statement.where(Finding.kev == kev)
    if q:
        like = f"%{q}%"
        statement = statement.where(
            or_(Finding.title.ilike(like), Finding.location.ilike(like))
        )
    statement = statement.order_by(Finding.id.desc()).limit(limit).offset(offset)
    findings = session.execute(statement).scalars().all()
    return [_finding_dict(f) for f in findings]


@router.post("/import")
def import_finding(
    payload: FindingImport,
    request: Request,
    session: Session = Depends(get_session),
):
    asset, asset_kind, asset_value = _resolve_asset(session, payload)
    fingerprint = _fingerprint(payload, asset_kind, asset_value)
    if not fingerprint:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="fingerprint required",
        )

    finding, created, reopened = upsert_finding(
        session,
        fingerprint=fingerprint,
        title=payload.title,
        severity=payload.severity,
        asset=asset,
        cve=payload.cve,
        epss=payload.epss,
        kev=payload.kev,
        location=payload.location,
        reproduction=payload.reproduction,
        impact=payload.impact,
        remediation=payload.remediation,
    )
    write_audit(
        session,
        "finding.import",
        actor(request),
        target=fingerprint,
        detail={"created": created, "reopened": reopened},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(finding)

    if created and finding.severity in (Severity.high, Severity.critical):
        notifier = getattr(request.app.state, "notifier", None)
        if notifier is not None:
            try:
                notifier.notify_finding(finding)
            except Exception:
                pass

    if created:
        return JSONResponse(
            status_code=http_status.HTTP_201_CREATED,
            content=_finding_dict(finding, include_history=True),
        )
    return _finding_dict(finding, include_history=True)


@router.get("/stats")
def finding_stats(session: Session = Depends(get_session)) -> dict:
    by_severity = dict(
        session.execute(
            select(Finding.severity, func.count()).group_by(Finding.severity)
        ).all()
    )
    by_status = dict(
        session.execute(
            select(Finding.status, func.count()).group_by(Finding.status)
        ).all()
    )
    total = session.execute(select(func.count()).select_from(Finding)).scalar_one()
    return {
        "total": total,
        "by_severity": {s.value: by_severity.get(s, 0) for s in Severity},
        "by_status": {s.value: by_status.get(s, 0) for s in FindingStatus},
    }


@router.get("/{finding_id}")
def get_finding(
    finding_id: int, session: Session = Depends(get_session)
) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return _finding_dict(finding, include_history=True)


@router.post("/{finding_id}/status")
def change_status(
    finding_id: int,
    payload: StatusChange,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    if finding.status == payload.status:
        return _finding_dict(finding, include_history=True)

    previous = finding.status
    finding.status = payload.status
    finding.history.append(
        FindingHistory(old_status=previous, new_status=payload.status, note=payload.note)
    )
    write_audit(
        session,
        "finding.status",
        actor(request),
        target=finding.fingerprint,
        detail={"id": finding.id, "from": previous.value, "to": payload.status.value},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(finding)
    return _finding_dict(finding, include_history=True)


@router.get("/sla/breached")
def sla_breached(session: Session = Depends(get_session)) -> list[dict]:
    """Return all open findings that have exceeded their SLA deadline."""
    from app.soc.sla import get_breached_findings, sla_status
    pairs = get_breached_findings(session)
    return [
        {
            **_finding_dict(f),
            "sla": {
                "sla_days": s.sla_days,
                "age_days": s.age_days,
                "days_overdue": -s.days_remaining,
                "due_at": s.due_at.isoformat(),
            },
        }
        for f, s in pairs
    ]


@router.get("/{finding_id}/sla")
def get_finding_sla(finding_id: int, session: Session = Depends(get_session)) -> dict:
    """Return SLA status for a specific finding."""
    from app.soc.sla import sla_status
    finding = session.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="finding not found")
    s = sla_status(finding)
    return {
        "finding_id": s.finding_id,
        "severity": s.severity,
        "sla_days": s.sla_days,
        "age_days": s.age_days,
        "days_remaining": s.days_remaining,
        "breached": s.breached,
        "due_at": s.due_at.isoformat(),
    }
assets_router = APIRouter(prefix="/assets", tags=["findings"])


@assets_router.get("")
def list_assets(
    limit: int = Query(500, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[dict]:
    rows = session.execute(select(Asset).limit(limit)).scalars().all()
    return [_asset_dict(asset) for asset in rows]
