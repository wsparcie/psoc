"""Read-only CVE library API."""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.cve.match import match_all
from app.db import get_session
from app.models import Cve, Severity

router = APIRouter(prefix="/cves", tags=["cve"])


def _cve_dict(row: Cve) -> dict:
    return {
        "id": row.id,
        "cve_id": row.cve_id,
        "description": row.description,
        "cvss_score": row.cvss_score,
        "severity": row.severity.value if row.severity else None,
        "published": row.published.isoformat() if row.published else None,
        "modified": row.modified.isoformat() if row.modified else None,
        "kev": row.kev,
        "kev_due_date": row.kev_due_date,
        "epss": row.epss,
        "epss_percentile": row.epss_percentile,
    }


@router.get("")
def list_cves(
    kev: bool | None = None,
    severity: Severity | None = None,
    q: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[dict]:
    statement = select(Cve)
    if kev is not None:
        statement = statement.where(Cve.kev == kev)
    if severity is not None:
        statement = statement.where(Cve.severity == severity)
    if q:
        like = f"%{q}%"
        statement = statement.where(
            or_(Cve.cve_id.ilike(like), Cve.description.ilike(like))
        )
    statement = statement.order_by(Cve.cve_id).limit(limit)
    return [_cve_dict(row) for row in session.execute(statement).scalars().all()]


@router.post("/match")
def match(session: Session = Depends(get_session)) -> dict:
    return match_all(session)


@router.post("/kev-check")
def kev_check_endpoint(
    payload: dict,
    session: Session = Depends(get_session),
) -> list[dict]:
    """Live KEV + EPSS enrichment for a list of CVE IDs.

    Body: {"cve_ids": ["CVE-2024-1234", ...]}
    Returns enrichment for each CVE with is_kev, kev_due_date, epss_score.
    """
    from app.cve.kev_enrich import kev_check
    cve_ids: list[str] = payload.get("cve_ids", [])
    if not cve_ids or not isinstance(cve_ids, list):
        raise HTTPException(status_code=422, detail="cve_ids list required")
    if len(cve_ids) > 200:
        raise HTTPException(status_code=422, detail="max 200 CVE IDs per request")
    enrichments = kev_check([c.upper() for c in cve_ids])
    return [
        {
            "cve_id": e.cve_id,
            "is_kev": e.is_kev,
            "kev_due_date": e.kev_due_date,
            "kev_vendor": e.kev_vendor,
            "kev_product": e.kev_product,
            "epss_score": e.epss_score,
        }
        for e in enrichments
    ]


@router.get("/{cve_id}")
def get_cve(cve_id: str, session: Session = Depends(get_session)) -> dict:
    row = session.execute(
        select(Cve).where(Cve.cve_id == cve_id.upper())
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return _cve_dict(row)


@router.get("/patch-queue")
def patch_queue(
    limit: int = 100,
    session: Session = Depends(get_session),
) -> list[dict]:
    """Return CVEs ranked by patching priority (CVSS + KEV + EPSS + asset criticality)."""
    from app.cve.patch_queue import build_patch_queue
    entries = build_patch_queue(session, limit=limit)
    return [
        {
            "cve_id": e.cve_id,
            "asset_id": e.asset_id,
            "asset_name": e.asset_name,
            "cvss_score": e.cvss_score,
            "is_kev": e.is_kev,
            "kev_due_date": e.kev_due_date,
            "epss_score": e.epss_score,
            "asset_criticality": e.asset_criticality,
            "priority_score": e.priority_score,
        }
        for e in entries
    ]
