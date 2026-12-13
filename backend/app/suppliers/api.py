"""ICT supplier register API.

Tracks third-party suppliers (SaaS, cloud, integrators) for NIS2 supply-chain
risk management.  Each supplier has a risk tier (critical/high/medium/low),
review interval, next review date, and optional notes.

GET    /suppliers              — list (filterable by tier, overdue)
POST   /suppliers              — create
GET    /suppliers/{id}         — get one
PATCH  /suppliers/{id}         — update
DELETE /suppliers/{id}         — delete (admin)
POST   /suppliers/{id}/review  — record a review (updates last_reviewed_at,
                                  recalculates next_review_at)
GET    /suppliers/overdue       — list suppliers past their review date
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import ICTSupplier
from app.security import actor, client_ip, session_role
from app.config import Settings

router = APIRouter(prefix="/suppliers", tags=["suppliers"])

RiskTier = Literal["critical", "high", "medium", "low"]

# Review intervals by tier (days)
REVIEW_INTERVALS: dict[str, int] = {
    "critical": 90,
    "high": 180,
    "medium": 365,
    "low": 730,
}


def _next_review(tier: str, from_date: datetime) -> datetime:
    days = REVIEW_INTERVALS.get(tier, 365)
    return from_date + timedelta(days=days)


def _supplier_dict(s: ICTSupplier) -> dict:
    return {
        "id": s.id,
        "name": s.name,
        "category": s.category,
        "tier": s.tier,
        "contract_ref": s.contract_ref,
        "contact_email": s.contact_email,
        "notes": s.notes,
        "last_reviewed_at": s.last_reviewed_at.isoformat() if s.last_reviewed_at else None,
        "next_review_at": s.next_review_at.isoformat() if s.next_review_at else None,
        "overdue": (
            s.next_review_at is not None and
            s.next_review_at < datetime.now(timezone.utc)
        ),
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }


class CreatePayload(BaseModel):
    name: str
    category: str | None = None
    tier: RiskTier = "medium"
    contract_ref: str | None = None
    contact_email: str | None = None
    notes: str | None = None


class PatchPayload(BaseModel):
    name: str | None = None
    category: str | None = None
    tier: RiskTier | None = None
    contract_ref: str | None = None
    contact_email: str | None = None
    notes: str | None = None


class ReviewPayload(BaseModel):
    notes: str | None = None


@router.get("")
def list_suppliers(
    tier: str | None = None,
    overdue_only: bool = False,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(ICTSupplier).order_by(ICTSupplier.name)
    if tier:
        q = q.where(ICTSupplier.tier == tier)
    rows = session.execute(q).scalars().all()
    if overdue_only:
        now = datetime.now(timezone.utc)
        rows = [r for r in rows if r.next_review_at and r.next_review_at < now]
    return [_supplier_dict(r) for r in rows]


@router.get("/overdue")
def list_overdue(session: Session = Depends(get_session)) -> list[dict]:
    now = datetime.now(timezone.utc)
    rows = session.execute(
        select(ICTSupplier).where(ICTSupplier.next_review_at < now)
    ).scalars().all()
    return [_supplier_dict(r) for r in rows]


@router.post("", status_code=201)
def create_supplier(
    payload: CreatePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    now = datetime.now(timezone.utc)
    s = ICTSupplier(
        name=payload.name,
        category=payload.category,
        tier=payload.tier,
        contract_ref=payload.contract_ref,
        contact_email=payload.contact_email,
        notes=payload.notes,
        last_reviewed_at=None,
        next_review_at=_next_review(payload.tier, now),
        created_at=now,
    )
    session.add(s)
    session.commit()
    session.refresh(s)
    write_audit(session, "supplier.create", actor(request), target=payload.name, ip=client_ip(request))
    return _supplier_dict(s)


@router.get("/{supplier_id}")
def get_supplier(supplier_id: int, session: Session = Depends(get_session)) -> dict:
    s = session.get(ICTSupplier, supplier_id)
    if not s:
        raise HTTPException(404)
    return _supplier_dict(s)


@router.patch("/{supplier_id}")
def patch_supplier(
    supplier_id: int,
    payload: PatchPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    s = session.get(ICTSupplier, supplier_id)
    if not s:
        raise HTTPException(404)
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(s, field, value)
    if payload.tier is not None and s.next_review_at is not None:
        # Recalculate next review from now when tier changes
        now = datetime.now(timezone.utc)
        s.next_review_at = _next_review(s.tier, now)
    session.commit()
    session.refresh(s)
    write_audit(session, "supplier.patch", actor(request), target=str(supplier_id),
                detail=payload.model_dump(exclude_none=True), ip=client_ip(request))
    return _supplier_dict(s)


@router.delete("/{supplier_id}", status_code=204, response_model=None)
def delete_supplier(
    supplier_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    if session_role(request, Settings()) != "admin":
        raise HTTPException(403, detail="admin role required")
    s = session.get(ICTSupplier, supplier_id)
    if not s:
        raise HTTPException(404)
    session.delete(s)
    session.commit()
    write_audit(session, "supplier.delete", actor(request), target=str(supplier_id), ip=client_ip(request))


@router.post("/{supplier_id}/review")
def record_review(
    supplier_id: int,
    payload: ReviewPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    s = session.get(ICTSupplier, supplier_id)
    if not s:
        raise HTTPException(404)
    now = datetime.now(timezone.utc)
    s.last_reviewed_at = now
    s.next_review_at = _next_review(s.tier, now)
    if payload.notes:
        s.notes = (s.notes or "") + f"\n[{now.date()}] {payload.notes}"
    session.commit()
    session.refresh(s)
    write_audit(session, "supplier.review", actor(request), target=str(supplier_id),
                detail={"notes": payload.notes}, ip=client_ip(request))
    return _supplier_dict(s)
