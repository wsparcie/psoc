"""Agent endpoints. Drafts never change a finding until a human accepts them."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.triage import triage_finding
from app.audit import write_audit
from app.db import get_session
from app.models import Finding, FindingDraft
from app.security import actor, client_ip

router = APIRouter(tags=["agents"])


def _draft_dict(draft: FindingDraft) -> dict:
    return {
        "id": draft.id,
        "finding_id": draft.finding_id,
        "impact": draft.impact,
        "reproduction": draft.reproduction,
        "remediation": draft.remediation,
        "model": draft.model,
        "accepted": draft.accepted,
        "created_at": draft.created_at.isoformat() if draft.created_at else None,
    }


def _llm(request: Request):
    client = getattr(request.app.state, "llm", None)
    if client is None:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="LLM is not configured",
        )
    return client


@router.post("/findings/{finding_id}/triage")
def triage(
    finding_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    client = _llm(request)
    draft = triage_finding(session, finding, client)
    write_audit(
        session,
        "finding.triage",
        actor(request),
        target=finding.fingerprint,
        detail={"finding_id": finding.id, "draft_id": draft.id},
        ip=client_ip(request),
    )
    session.commit()
    return _draft_dict(draft)


@router.get("/findings/{finding_id}/drafts")
def list_drafts(
    finding_id: int, session: Session = Depends(get_session)
) -> list[dict]:
    drafts = (
        session.execute(
            select(FindingDraft)
            .where(FindingDraft.finding_id == finding_id)
            .order_by(FindingDraft.id)
        )
        .scalars()
        .all()
    )
    return [_draft_dict(draft) for draft in drafts]


@router.post("/drafts/{draft_id}/accept")
def accept_draft(
    draft_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    draft = session.get(FindingDraft, draft_id)
    if draft is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    if draft.accepted:
        return {"draft_id": draft.id, "finding_id": draft.finding_id, "accepted": True}

    finding = session.get(Finding, draft.finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="finding not found"
        )
    finding.impact = draft.impact
    finding.reproduction = draft.reproduction
    finding.remediation = draft.remediation
    draft.accepted = True
    write_audit(
        session,
        "finding.draft.accept",
        actor(request),
        target=finding.fingerprint,
        detail={"finding_id": finding.id, "draft_id": draft.id},
        ip=client_ip(request),
    )
    session.commit()
    return {"draft_id": draft.id, "finding_id": finding.id, "accepted": True}
