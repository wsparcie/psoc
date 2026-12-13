"""TOTP 2FA tests (no real HTTP calls; pyotp used directly)."""

from __future__ import annotations

import pyotp
import pytest
from unittest.mock import MagicMock, patch

from app.totp.api import confirm_totp, verify_totp, disable_totp, setup_totp, ConfirmPayload, VerifyPayload


def _make_request(username: str = "alice") -> MagicMock:
    req = MagicMock()
    req.session = {"username": username, "role": "operator", "authenticated": True}
    req.headers = {}
    req.client = MagicMock()
    req.client.host = "127.0.0.1"
    return req


def _make_user(username: str = "alice", totp_secret: str | None = None, enabled: bool = False) -> MagicMock:
    u = MagicMock()
    u.username = username
    u.totp_secret = totp_secret
    u.totp_enabled = enabled
    return u


def _make_session(user: MagicMock) -> MagicMock:
    session = MagicMock()
    result = MagicMock()
    result.scalar_one_or_none.return_value = user
    session.execute.return_value = result
    return session


# ---------------------------------------------------------------------------
# confirm_totp
# ---------------------------------------------------------------------------

def test_confirm_valid_code():
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=False)
    session = _make_session(user)
    code = pyotp.TOTP(secret).now()
    result = confirm_totp(ConfirmPayload(code=code), _make_request(), session)
    assert result["enabled"] is True
    assert user.totp_enabled is True


def test_confirm_invalid_code_raises():
    from fastapi import HTTPException
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=False)
    session = _make_session(user)
    with pytest.raises(HTTPException) as exc:
        confirm_totp(ConfirmPayload(code="000000"), _make_request(), session)
    assert exc.value.status_code == 422


def test_confirm_already_enabled_raises():
    from fastapi import HTTPException
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=True)
    session = _make_session(user)
    with pytest.raises(HTTPException) as exc:
        confirm_totp(ConfirmPayload(code="123456"), _make_request(), session)
    assert exc.value.status_code == 409


# ---------------------------------------------------------------------------
# verify_totp
# ---------------------------------------------------------------------------

def test_verify_valid():
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=True)
    session = _make_session(user)
    code = pyotp.TOTP(secret).now()
    result = verify_totp(VerifyPayload(username="alice", code=code), _make_request(), session)
    assert result["valid"] is True
    assert result["required"] is True


def test_verify_invalid():
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=True)
    session = _make_session(user)
    result = verify_totp(VerifyPayload(username="alice", code="000000"), _make_request(), session)
    assert result["valid"] is False


def test_verify_no_2fa_always_valid():
    user = _make_user(totp_secret=None, enabled=False)
    session = _make_session(user)
    result = verify_totp(VerifyPayload(username="alice", code="000000"), _make_request(), session)
    assert result["valid"] is True
    assert result["required"] is False


# ---------------------------------------------------------------------------
# disable_totp
# ---------------------------------------------------------------------------

def test_disable_with_valid_code():
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=True)
    session = _make_session(user)
    code = pyotp.TOTP(secret).now()
    result = disable_totp(ConfirmPayload(code=code), _make_request(), session)
    assert result["enabled"] is False
    assert user.totp_enabled is False
    assert user.totp_secret is None


def test_disable_invalid_code_raises():
    from fastapi import HTTPException
    secret = pyotp.random_base32()
    user = _make_user(totp_secret=secret, enabled=True)
    session = _make_session(user)
    with pytest.raises(HTTPException) as exc:
        disable_totp(ConfirmPayload(code="000000"), _make_request(), session)
    assert exc.value.status_code == 422
