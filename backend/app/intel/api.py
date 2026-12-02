"""Lookup API. Only in-scope (owned) assets may be queried."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.intel.providers import MissingKey, lookup
from app.models import Asset, AssetKind
from app.scope import OutOfScope
from app.scope_store import policy_from_session
from app.security import actor, client_ip

router = APIRouter(prefix="/intel", tags=["intel"])

PROVIDERS = frozenset({"shodan", "censys", "zoomeye"})


class LookupIn(BaseModel):
    target: str


def _upsert_service(session: Session, value: str, service: str | None) -> None:
    asset = session.execute(
        select(Asset).where(Asset.kind == AssetKind.service, Asset.value == value)
    ).scalar_one_or_none()
    if asset is None:
        asset = Asset(kind=AssetKind.service, value=value, technologies=[])
        session.add(asset)
    if service and service not in (asset.technologies or []):
        asset.technologies = sorted({*(asset.technologies or []), service})


@router.post("/{provider}")
def lookup_endpoint(
    provider: str,
    payload: LookupIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    if provider not in PROVIDERS:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="unknown provider"
        )
    try:
        host = policy_from_session(session).check(payload.target)
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc

    fetcher = getattr(request.app.state, "intel_fetcher", None)
    try:
        result = lookup(provider, host, fetcher) if fetcher else lookup(provider, host)
    except MissingKey as exc:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"missing API key: {exc}",
        ) from exc

    for entry in result["ports"]:
        if entry.get("port") is None:
            continue
        _upsert_service(session, f"{host}:{entry['port']}", entry.get("service"))
    write_audit(
        session,
        f"intel.{provider}",
        actor(request),
        target=host,
        detail={"ports": len(result["ports"])},
        ip=client_ip(request),
    )
    session.commit()
    return result
