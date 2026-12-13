"""Container image scanning API (Trivy).

POST   /trivy/scan              — scan an image, persist vulns, return summary
GET    /trivy/scans             — list past scan jobs
GET    /trivy/scans/{id}/vulns  — vulnerabilities for a scan
DELETE /trivy/scans/{id}        — remove scan record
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
from app.models import ContainerScan, ContainerVuln
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.trivy.scanner import scan_image

router = APIRouter(prefix="/trivy", tags=["trivy"])


class ScanPayload(BaseModel):
    image: str
    trivy_bin: str = "trivy"


@router.post("/scan", status_code=201)
def run_scan(
    payload: ScanPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    scope = policy_from_session(session)
    # Scope-check the registry host derived from the image reference
    registry_host = payload.image.split("/")[0] if "/" in payload.image else "docker.io"
    scope.check(registry_host)

    scan = ContainerScan(
        image=payload.image,
        started_at=datetime.now(timezone.utc),
        status="running",
    )
    session.add(scan)
    session.flush()

    try:
        vulns = scan_image(payload.image, trivy_bin=payload.trivy_bin)
        for v in vulns:
            session.add(ContainerVuln(
                scan_id=scan.id,
                vuln_id=v.vuln_id,
                pkg_name=v.pkg_name,
                installed_version=v.installed_version,
                fixed_version=v.fixed_version,
                severity=v.severity,
                title=v.title,
                cvss_score=v.cvss_score,
            ))
        scan.status = "done"
        scan.vuln_count = len(vulns)
        scan.critical_count = sum(1 for v in vulns if v.severity == "critical")
        scan.high_count = sum(1 for v in vulns if v.severity == "high")
    except Exception as exc:
        scan.status = "error"
        scan.error = str(exc)[:500]
        vulns = []

    scan.finished_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(scan)
    write_audit(session, "trivy.scan", actor(request),
                target=payload.image,
                detail={"scan_id": scan.id, "status": scan.status},
                ip=client_ip(request))
    return {
        "scan_id": scan.id,
        "image": scan.image,
        "status": scan.status,
        "vuln_count": scan.vuln_count,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "error": scan.error,
    }


@router.get("/scans")
def list_scans(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(ContainerScan).order_by(ContainerScan.started_at.desc()).limit(500)
    ).scalars().all()
    return [{"id": r.id, "image": r.image, "status": r.status,
             "vuln_count": r.vuln_count, "critical_count": r.critical_count,
             "high_count": r.high_count, "error": r.error,
             "started_at": r.started_at.isoformat() if r.started_at else None,
             "finished_at": r.finished_at.isoformat() if r.finished_at else None}
            for r in rows]


@router.get("/scans/{scan_id}/vulns")
def get_vulns(scan_id: int, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(ContainerVuln).where(ContainerVuln.scan_id == scan_id)
        .order_by(ContainerVuln.severity, ContainerVuln.cvss_score.desc().nulls_last())
    ).scalars().all()
    return [{"id": r.id, "vuln_id": r.vuln_id, "pkg_name": r.pkg_name,
             "installed_version": r.installed_version, "fixed_version": r.fixed_version,
             "severity": r.severity, "title": r.title, "cvss_score": r.cvss_score}
            for r in rows]


@router.delete("/scans/{scan_id}", status_code=204, response_model=None)
def delete_scan(scan_id: int, request: Request, session: Session = Depends(get_session)) -> None:
    scan = session.get(ContainerScan, scan_id)
    if not scan:
        raise HTTPException(404)
    session.execute(
        select(ContainerVuln).where(ContainerVuln.scan_id == scan_id)
    )
    for v in session.execute(
        select(ContainerVuln).where(ContainerVuln.scan_id == scan_id)
    ).scalars():
        session.delete(v)
    session.delete(scan)
    session.commit()
    write_audit(session, "trivy.scan.delete", actor(request), target=str(scan_id),
                ip=client_ip(request))
