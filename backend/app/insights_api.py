"""Insight endpoints: safe PoC plans and the attack-surface graph."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from sqlalchemy.orm import Session

from app.agents.api import _run_dict
from app.agents.verification import create_run
from app.api_scan.poc import build_poc
from app.audit import write_audit
from app.db import get_session
from app.graph import build_graph
from app.models import Finding
from app.security import actor, client_ip

router = APIRouter(tags=["insights"])


def _finding(session: Session, finding_id: int) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    return finding


@router.get("/graph")
def graph(session: Session = Depends(get_session)) -> dict:
    try:
        return build_graph(session)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get("/findings/{finding_id}/poc")
def poc(finding_id: int, session: Session = Depends(get_session)) -> dict:
    return build_poc(_finding(session, finding_id))


@router.post("/findings/{finding_id}/poc/verify")
def poc_verify(
    finding_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    finding = _finding(session, finding_id)
    run = create_run(session, finding)
    write_audit(
        session,
        "poc.verify",
        actor(request),
        target=finding.fingerprint,
        detail={"finding_id": finding.id, "run_id": run.id},
        ip=client_ip(request),
    )
    session.commit()
    return _run_dict(run)
