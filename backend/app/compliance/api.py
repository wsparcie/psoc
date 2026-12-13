"""Compliance incident report API.

Endpoints:
  GET  /compliance/reports              — list (operator+)
  POST /compliance/reports              — create draft (operator+)
  GET  /compliance/reports/{id}         — get one (operator+)
  PATCH /compliance/reports/{id}        — update fields (operator+)
  POST /compliance/reports/{id}/submit  — draft → submitted (operator+)
  POST /compliance/reports/{id}/close   — submitted → closed (operator+)
  GET  /compliance/reports/{id}/pdf     — download PDF (operator+)
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.compliance.deadlines import compute_deadlines
from app.compliance.pdf import render_pdf
from app.db import get_session
from app.models import COMPLIANCE_REGULATIONS, ComplianceReport
from app.security import actor, client_ip

router = APIRouter(prefix="/compliance/reports", tags=["compliance"])


def _dl_to_dict(deadlines: dict) -> dict:
    """Serialize deadline datetimes to ISO strings."""
    return {
        k: (v.isoformat() if isinstance(v, datetime) else v)
        for k, v in deadlines.items()
    }


def _report_dict(r: ComplianceReport) -> dict:
    return {
        "id": r.id,
        "regulation": r.regulation,
        "status": r.status,
        "severity": r.severity,
        "title": r.title,
        "description": r.description,
        "affected_systems": r.affected_systems,
        "root_cause": r.root_cause,
        "impact": r.impact,
        "containment_actions": r.containment_actions,
        "lessons_learned": r.lessons_learned,
        "incident_at": r.incident_at.isoformat() if r.incident_at else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "submitted_at": r.submitted_at.isoformat() if r.submitted_at else None,
        "closed_at": r.closed_at.isoformat() if r.closed_at else None,
        "created_by": r.created_by,
        "submitted_by": r.submitted_by,
        "deadlines": r.deadlines or {},
        "alert_id": r.alert_id,
        "overdue": _overdue_flags(r),
    }


def _overdue_flags(r: ComplianceReport) -> list[str]:
    if r.status in ("submitted", "closed"):
        return []
    now = datetime.now(timezone.utc)
    overdue = []
    for milestone, iso in (r.deadlines or {}).items():
        if iso and datetime.fromisoformat(iso) < now:
            overdue.append(milestone)
    return overdue


class CreatePayload(BaseModel):
    regulation: str
    title: str
    incident_at: datetime
    severity: str | None = None
    description: str | None = None
    affected_systems: str | None = None
    alert_id: int | None = None


class UpdatePayload(BaseModel):
    title: str | None = None
    severity: str | None = None
    description: str | None = None
    affected_systems: str | None = None
    root_cause: str | None = None
    impact: str | None = None
    containment_actions: str | None = None
    lessons_learned: str | None = None


@router.get("")
def list_reports(
    regulation: str | None = None,
    status: str | None = None,
    limit: int = 200,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(ComplianceReport).order_by(ComplianceReport.id.desc()).limit(limit)
    if regulation:
        q = q.where(ComplianceReport.regulation == regulation)
    if status:
        q = q.where(ComplianceReport.status == status)
    return [_report_dict(r) for r in session.execute(q).scalars().all()]


@router.post("", status_code=201)
def create_report(
    payload: CreatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if payload.regulation not in COMPLIANCE_REGULATIONS:
        raise HTTPException(422, detail=f"regulation must be one of {COMPLIANCE_REGULATIONS}")
    incident_at = payload.incident_at
    if incident_at.tzinfo is None:
        incident_at = incident_at.replace(tzinfo=timezone.utc)
    deadlines = compute_deadlines(payload.regulation, incident_at)
    report = ComplianceReport(
        regulation=payload.regulation,
        title=payload.title,
        incident_at=incident_at,
        severity=payload.severity,
        description=payload.description,
        affected_systems=payload.affected_systems,
        alert_id=payload.alert_id,
        created_by=actor(request),
        status="draft",
        created_at=datetime.now(timezone.utc),
        deadlines=_dl_to_dict(deadlines),
    )
    session.add(report)
    session.commit()
    session.refresh(report)
    write_audit(session, "compliance.create", actor(request), target=str(report.id),
                detail={"regulation": report.regulation, "title": report.title}, ip=client_ip(request))
    return _report_dict(report)


@router.get("/{report_id}")
def get_report(report_id: int, session: Session = Depends(get_session)) -> dict:
    r = session.get(ComplianceReport, report_id)
    if not r:
        raise HTTPException(404)
    return _report_dict(r)


@router.patch("/{report_id}")
def update_report(
    report_id: int,
    payload: UpdatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    r = session.get(ComplianceReport, report_id)
    if not r:
        raise HTTPException(404)
    if r.status == "closed":
        raise HTTPException(409, detail="cannot edit a closed report")
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(r, field, value)
    session.commit()
    session.refresh(r)
    write_audit(session, "compliance.update", actor(request), target=str(report_id),
                detail=payload.model_dump(exclude_none=True), ip=client_ip(request))
    return _report_dict(r)


@router.post("/{report_id}/submit")
def submit_report(
    report_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    r = session.get(ComplianceReport, report_id)
    if not r:
        raise HTTPException(404)
    if r.status != "draft":
        raise HTTPException(409, detail=f"cannot submit report in status: {r.status}")
    r.status = "submitted"
    r.submitted_at = datetime.now(timezone.utc)
    r.submitted_by = actor(request)
    session.commit()
    session.refresh(r)
    write_audit(session, "compliance.submit", actor(request), target=str(report_id),
                detail={"regulation": r.regulation}, ip=client_ip(request))
    return _report_dict(r)


@router.post("/{report_id}/close")
def close_report(
    report_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    r = session.get(ComplianceReport, report_id)
    if not r:
        raise HTTPException(404)
    if r.status != "submitted":
        raise HTTPException(409, detail=f"cannot close report in status: {r.status}")
    r.status = "closed"
    r.closed_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(r)
    write_audit(session, "compliance.close", actor(request), target=str(report_id),
                detail={"regulation": r.regulation}, ip=client_ip(request))
    return _report_dict(r)


@router.get("/{report_id}/pdf")
def download_pdf(
    report_id: int,
    session: Session = Depends(get_session),
) -> Response:
    r = session.get(ComplianceReport, report_id)
    if not r:
        raise HTTPException(404)
    data = _report_dict(r)
    # Convert deadline ISO strings back to datetimes for PDF rendering
    if r.deadlines:
        data["deadlines"] = {
            k: datetime.fromisoformat(v) if v else None
            for k, v in r.deadlines.items()
        }
    # Include full datetime objects for PDF formatting
    for field in ("incident_at", "created_at", "submitted_at", "closed_at"):
        val = getattr(r, field, None)
        if val:
            data[field] = val
    pdf_bytes = render_pdf(data)
    filename = f"incident-{r.regulation}-{r.id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
