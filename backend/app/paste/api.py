"""Paste monitoring API.

GET    /paste/terms             — list monitored terms
POST   /paste/terms             — add a term to monitor
DELETE /paste/terms/{id}        — remove a term
POST   /paste/scan              — run a scan now against all active terms
GET    /paste/hits              — list previous hits
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import PasteTerm, PasteHit as PasteHitModel
from app.security import actor, client_ip

router = APIRouter(prefix="/paste", tags=["paste"])


class AddTermPayload(BaseModel):
    term: str
    description: str | None = None


@router.get("/terms")
def list_terms(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(PasteTerm).order_by(PasteTerm.id)).scalars().all()
    return [{"id": r.id, "term": r.term, "description": r.description,
             "enabled": r.enabled, "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in rows]


@router.post("/terms", status_code=201)
def add_term(
    payload: AddTermPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    t = PasteTerm(term=payload.term, description=payload.description,
                  enabled=True, created_at=datetime.now(timezone.utc))
    session.add(t)
    session.commit()
    session.refresh(t)
    write_audit(session, "paste.term.add", actor(request), target=payload.term, ip=client_ip(request))
    return {"id": t.id, "term": t.term}


@router.delete("/terms/{term_id}", status_code=204, response_model=None)
def delete_term(term_id: int, request: Request, session: Session = Depends(get_session)) -> None:
    t = session.get(PasteTerm, term_id)
    if not t:
        raise HTTPException(404)
    session.delete(t)
    session.commit()
    write_audit(session, "paste.term.delete", actor(request), target=str(term_id), ip=client_ip(request))


@router.post("/scan")
def run_scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.paste.monitor import scan as do_scan
    terms_rows = session.execute(
        select(PasteTerm).where(PasteTerm.enabled == True)  # noqa: E712
    ).scalars().all()
    terms = [t.term for t in terms_rows]
    if not terms:
        return {"hits": 0}
    hits = do_scan(terms)
    stored = 0
    for h in hits:
        row = PasteHitModel(
            term=h.term, source=h.source, url=h.url,
            snippet=h.snippet, found_at=h.found_at,
        )
        session.add(row)
        stored += 1
    session.commit()
    write_audit(session, "paste.scan", actor(request),
                detail={"terms": len(terms), "hits": stored}, ip=client_ip(request))
    return {"hits": stored}


@router.get("/hits")
def list_hits(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(PasteHitModel).order_by(PasteHitModel.found_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "term": r.term, "source": r.source, "url": r.url,
             "snippet": r.snippet, "found_at": r.found_at.isoformat() if r.found_at else None}
            for r in rows]
