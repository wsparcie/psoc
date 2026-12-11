"""API scanning endpoints: discovery, JWT analysis and exposure probing."""

import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api_scan.discover import discover_api, import_spec
from app.api_scan.fuzz import ApprovalRequired, fuzz_api
from app.api_scan.http import default_fetcher
from app.api_scan.jwt import analyze
from app.api_scan.openapi_probe import probe_openapi
from app.audit import write_audit
from app.db import get_session
from app.scope import OutOfScope
from app.scope_store import policy_from_session
from app.security import actor, client_ip

router = APIRouter(prefix="/api", tags=["api-scan"])


class DiscoverIn(BaseModel):
    target: str
    bearer_token: str | None = None


class SpecIn(BaseModel):
    target: str
    document: dict


class ProbeIn(BaseModel):
    target: str
    document: dict
    approved: bool = False
    bearer_token: str | None = None


class JwtIn(BaseModel):
    token: str


class FuzzIn(BaseModel):
    target: str
    approved: bool = False


def _fetcher(request: Request):
    return getattr(request.app.state, "api_fetcher", None) or default_fetcher


@router.post("/discover")
def discover(
    payload: DiscoverIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    fetcher = _fetcher(request)
    headers = (
        {"Authorization": f"Bearer {payload.bearer_token}"}
        if payload.bearer_token
        else None
    )
    try:
        result = discover_api(
            session,
            payload.target,
            fetcher,
            policy_from_session(session),
            headers=headers,
        )
    except OutOfScope as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    except Exception as exc:  # network/parse failure is a bad gateway
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_502_BAD_GATEWAY,
            detail=f"discovery request failed: {exc}",
        ) from exc
    write_audit(
        session,
        "api.discover",
        actor(request),
        target=result["target"],
        detail={
            "openapi": bool(result.get("openapi")),
            "graphql": bool(result.get("graphql")),
            "findings": result.get("findings_created", 0),
        },
        ip=client_ip(request),
    )
    session.commit()
    return result


@router.post("/openapi/import")
def openapi_import(
    payload: SpecIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    try:
        result = import_spec(
            session, payload.target, payload.document, policy_from_session(session)
        )
    except OutOfScope as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    except ValueError as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    write_audit(
        session,
        "api.openapi_import",
        actor(request),
        target=result["target"],
        detail={"endpoints": len(result["endpoints"])},
        ip=client_ip(request),
    )
    session.commit()
    return result


@router.post("/openapi/probe")
def openapi_probe(
    payload: ProbeIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if not payload.approved:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="explicit human approval required",
        )
    headers = (
        {"Authorization": f"Bearer {payload.bearer_token}"}
        if payload.bearer_token
        else None
    )
    try:
        result = probe_openapi(
            session,
            payload.target,
            payload.document,
            _fetcher(request),
            policy_from_session(session),
            approved=True,
            headers=headers,
            sleep=time.sleep,
        )
    except ApprovalRequired as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except OutOfScope as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    except ValueError as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    except Exception as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_502_BAD_GATEWAY,
            detail=f"probe request failed: {exc}",
        ) from exc
    write_audit(
        session,
        "api.openapi_probe",
        actor(request),
        target=result["target"],
        detail={
            "requests": len(result["requests"]),
            "findings": result.get("findings_created", 0),
        },
        ip=client_ip(request),
    )
    session.commit()
    return result


@router.post("/jwt/analyze")
def jwt_analyze(payload: JwtIn) -> dict:
    try:
        return analyze(payload.token)
    except ValueError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc


@router.post("/fuzz")
def fuzz(
    payload: FuzzIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if not payload.approved:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="explicit human approval required",
        )
    fetcher = _fetcher(request)
    try:
        result = fuzz_api(
            session,
            payload.target,
            fetcher,
            policy_from_session(session),
            approved=True,
            sleep=time.sleep,
        )
    except ApprovalRequired as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except OutOfScope as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    except Exception as exc:
        session.rollback()
        raise HTTPException(
            status_code=http_status.HTTP_502_BAD_GATEWAY,
            detail=f"fuzz request failed: {exc}",
        ) from exc
    write_audit(
        session,
        "api.fuzz",
        actor(request),
        target=result["target"],
        detail={"findings": result.get("findings_created", 0)},
        ip=client_ip(request),
    )
    session.commit()
    return result
