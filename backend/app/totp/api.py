"""TOTP 2FA API.

POST /totp/setup        — generate a new secret + provisioning URI for the caller
POST /totp/confirm      — verify first OTP code and enable 2FA on the account
POST /totp/verify       — verify an OTP code (used during login if 2FA is enabled)
DELETE /totp/disable    — disable 2FA (requires a valid OTP to confirm)

The secret is stored in users.totp_secret (base32).  It is returned ONLY during
setup so the user can scan the QR code; after confirm it is never returned again.
"""

from __future__ import annotations

import os

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import User
from app.security import actor, client_ip

router = APIRouter(prefix="/totp", tags=["auth"])

_ISSUER = "soc-center"


def _get_user(username: str, session: Session) -> User:
    user = session.execute(
        select(User).where(User.username == username)
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(404, detail="user not found")
    return user


class ConfirmPayload(BaseModel):
    code: str


class VerifyPayload(BaseModel):
    username: str
    code: str


@router.post("/setup")
def setup_totp(request: Request, session: Session = Depends(get_session)) -> dict:
    """Generate a new TOTP secret for the current user.

    Returns the provisioning URI (for QR code) and the base32 secret.
    The secret is stored unconfirmed; 2FA is NOT enabled until /totp/confirm.
    """
    username = actor(request)
    user = _get_user(username, session)
    if user.totp_enabled:
        raise HTTPException(409, detail="2FA already enabled; disable it first")
    secret = pyotp.random_base32()
    user.totp_secret = secret
    user.totp_enabled = False
    session.commit()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=username, issuer_name=_ISSUER)
    write_audit(session, "totp.setup", username, ip=client_ip(request))
    return {"provisioning_uri": uri, "secret": secret}


@router.post("/confirm")
def confirm_totp(
    payload: ConfirmPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    """Confirm the first OTP code, enabling 2FA on the account."""
    username = actor(request)
    user = _get_user(username, session)
    if user.totp_secret is None:
        raise HTTPException(400, detail="run /totp/setup first")
    if user.totp_enabled:
        raise HTTPException(409, detail="2FA already enabled")
    totp = pyotp.TOTP(user.totp_secret)
    if not totp.verify(payload.code, valid_window=1):
        raise HTTPException(422, detail="invalid or expired OTP code")
    user.totp_enabled = True
    session.commit()
    write_audit(session, "totp.enabled", username, ip=client_ip(request))
    return {"enabled": True}


@router.post("/verify")
def verify_totp(
    payload: VerifyPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    """Verify an OTP code during login.  Returns {valid: bool}."""
    user = _get_user(payload.username, session)
    if not user.totp_enabled or user.totp_secret is None:
        # 2FA not configured — treat as valid (not required)
        return {"valid": True, "required": False}
    totp = pyotp.TOTP(user.totp_secret)
    valid = totp.verify(payload.code, valid_window=1)
    return {"valid": valid, "required": True}


@router.delete("/disable")
def disable_totp(
    payload: ConfirmPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    """Disable 2FA.  Requires the current OTP code as proof of possession."""
    username = actor(request)
    user = _get_user(username, session)
    if not user.totp_enabled or user.totp_secret is None:
        raise HTTPException(400, detail="2FA is not enabled")
    totp = pyotp.TOTP(user.totp_secret)
    if not totp.verify(payload.code, valid_window=1):
        raise HTTPException(422, detail="invalid or expired OTP code")
    user.totp_secret = None
    user.totp_enabled = False
    session.commit()
    write_audit(session, "totp.disabled", username, ip=client_ip(request))
    return {"enabled": False}
