"""Agent endpoints. Drafts never change a finding until a human accepts them."""

import urllib.error

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from fastapi import status as http_status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.triage import triage_finding
from app.agents.remediation import (
    RemediationError,
    create_remediation,
    mark_merged,
    retest,
)
from app.agents.verification import (
    ApprovalRequired,
    ToolNotAllowed,
    approve_step,
    create_run,
    execute_step,
)
from app.audit import write_audit
from app.db import get_session
from app.models import (
    Finding,
    FindingDraft,
    Remediation,
    VerificationRun,
    VerificationStep,
)
from app.scope import OutOfScope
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


def _step_dict(step: VerificationStep) -> dict:
    return {
        "id": step.id,
        "run_id": step.run_id,
        "tool": step.tool,
        "target": step.target,
        "approved": step.approved,
        "executed": step.executed,
        "result": step.result,
    }


def _run_dict(run: VerificationRun) -> dict:
    return {
        "id": run.id,
        "finding_id": run.finding_id,
        "status": run.status,
        "steps": [_step_dict(step) for step in run.steps],
    }


@router.post("/findings/{finding_id}/verification")
def start_verification(
    finding_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    run = create_run(session, finding)
    write_audit(
        session,
        "verification.create",
        actor(request),
        target=finding.fingerprint,
        detail={"finding_id": finding.id, "run_id": run.id},
        ip=client_ip(request),
    )
    session.commit()
    return _run_dict(run)


@router.get("/verification/{run_id}")
def get_verification(
    run_id: int, session: Session = Depends(get_session)
) -> dict:
    run = session.get(VerificationRun, run_id)
    if run is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return _run_dict(run)


@router.post("/verification/steps/{step_id}/approve")
def approve_verification_step(
    step_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    step = session.get(VerificationStep, step_id)
    if step is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    run = session.get(VerificationRun, step.run_id)
    if run is not None:
        run.status = "approved"
    approve_step(session, step)
    write_audit(
        session,
        "verification.approve",
        actor(request),
        target=step.target,
        detail={"step_id": step.id, "tool": step.tool},
        ip=client_ip(request),
    )
    session.commit()
    return _step_dict(step)


@router.post("/verification/steps/{step_id}/execute")
def execute_verification_step(
    step_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    step = session.get(VerificationStep, step_id)
    if step is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    executor = getattr(request.app.state, "verifier_executor", None)
    if executor is None:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="verifier executor not configured",
        )
    try:
        step = execute_step(session, step, executor)
    except ToolNotAllowed as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail=f"tool not allowed: {exc}",
        ) from exc
    except ApprovalRequired as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    write_audit(
        session,
        "verification.execute",
        actor(request),
        target=step.target,
        detail={"step_id": step.id, "tool": step.tool},
        ip=client_ip(request),
    )
    session.commit()
    return _step_dict(step)


class RemediationIn(BaseModel):
    patch: str
    title: str | None = None


def _remediation_dict(remediation: Remediation) -> dict:
    return {
        "id": remediation.id,
        "finding_id": remediation.finding_id,
        "branch": remediation.branch,
        "pr_url": remediation.pr_url,
        "status": remediation.status,
        "retest_result": remediation.retest_result,
        "created_at": remediation.created_at.isoformat()
        if remediation.created_at
        else None,
    }


@router.post("/findings/{finding_id}/remediation")
def start_remediation(
    finding_id: int,
    payload: RemediationIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    vcs = getattr(request.app.state, "remediation_vcs", None)
    if vcs is None:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="VCS is not configured",
        )
    try:
        remediation = create_remediation(
            session, finding, vcs, patch=payload.patch, title=payload.title
        )
    except urllib.error.HTTPError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_502_BAD_GATEWAY,
            detail=f"VCS request failed: HTTP {exc.code}",
        ) from exc
    except urllib.error.URLError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_502_BAD_GATEWAY,
            detail=f"VCS request failed: {exc.reason}",
        ) from exc
    except KeyError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_502_BAD_GATEWAY,
            detail="VCS response did not include a pull request URL",
        ) from exc
    write_audit(
        session,
        "remediation.create",
        actor(request),
        target=finding.fingerprint,
        detail={"finding_id": finding.id, "pr_url": remediation.pr_url},
        ip=client_ip(request),
    )
    session.commit()
    return _remediation_dict(remediation)


@router.post("/remediations/{remediation_id}/merged")
def mark_remediation_merged(
    remediation_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    remediation = session.get(Remediation, remediation_id)
    if remediation is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    remediation = mark_merged(session, remediation)
    write_audit(
        session,
        "remediation.merged",
        actor(request),
        detail={"remediation_id": remediation.id},
        ip=client_ip(request),
    )
    session.commit()
    return _remediation_dict(remediation)


@router.post("/remediations/{remediation_id}/retest")
def retest_remediation(
    remediation_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    remediation = session.get(Remediation, remediation_id)
    if remediation is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    executor = getattr(request.app.state, "verifier_executor", None)
    if executor is None:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="retest executor not configured",
        )
    try:
        remediation = retest(session, remediation, executor)
    except RemediationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    write_audit(
        session,
        "remediation.retest",
        actor(request),
        detail={"remediation_id": remediation.id},
        ip=client_ip(request),
    )
    session.commit()
    return _remediation_dict(remediation)
