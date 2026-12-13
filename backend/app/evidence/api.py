"""Evidence chain API.

POST /evidence/bundle  — create and download a signed ZIP evidence bundle
GET  /evidence/verify  — verify a previously-downloaded bundle signature
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.evidence.bundle import build_bundle
from app.evidence.signing import verify_bytes, _get_signing_key
from app.security import actor, client_ip, session_role
from app.config import Settings

router = APIRouter(prefix="/evidence", tags=["evidence"])


class BundlePayload(BaseModel):
    alert_ids: list[int] | None = None
    since: datetime | None = None


class VerifyPayload(BaseModel):
    manifest_content: str   # UTF-8 text of the manifest.json from the bundle
    signature_hex: str      # Contents of manifest.sig from the bundle


@router.post("/bundle")
def create_bundle(
    payload: BundlePayload,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    """Build an evidence ZIP bundle.  Returns the ZIP file as a download."""
    if session_role(request, Settings()) not in ("admin", "operator"):
        raise HTTPException(403, detail="operator role required")
    zip_bytes, sig_hex = build_bundle(
        session,
        alert_ids=payload.alert_ids,
        since=payload.since,
    )
    write_audit(
        session,
        "evidence.bundle",
        actor(request),
        detail={
            "alert_ids": payload.alert_ids,
            "signed": sig_hex is not None,
        },
        ip=client_ip(request),
    )
    headers = {
        "Content-Disposition": (
            f'attachment; filename="evidence_{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")}.zip"'
        )
    }
    if sig_hex:
        headers["X-Evidence-Signature"] = sig_hex
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers=headers,
    )


@router.post("/verify")
def verify_bundle(
    payload: VerifyPayload,
    request: Request,
) -> dict:
    """Verify a manifest signature using the server's public key."""
    priv_pem = _get_signing_key()
    if priv_pem is None:
        raise HTTPException(503, detail="signing key not configured")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv = serialization.load_pem_private_key(priv_pem, password=None)
    pub_pem = priv.public_key().public_bytes(  # type: ignore[union-attr]
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    try:
        verify_bytes(
            payload.manifest_content.encode(),
            payload.signature_hex,
            pub_pem,
        )
        return {"valid": True}
    except ValueError as exc:
        return {"valid": False, "detail": str(exc)}
