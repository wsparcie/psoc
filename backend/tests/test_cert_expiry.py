"""TLS certificate expiry checker tests (no real network)."""

from __future__ import annotations

import ssl
import socket
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, MagicMock

from app.certmon.checker import check_cert, CertInfo


def _make_cert(days: int) -> dict:
    now = datetime.now(timezone.utc)
    not_after = now + timedelta(days=days)
    not_before = now - timedelta(days=90)
    fmt = r"%b %d %H:%M:%S %Y %Z"
    return {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Let's Encrypt"),),),
        "notAfter": not_after.strftime(fmt),
        "notBefore": not_before.strftime(fmt),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
    }


def test_check_cert_valid():
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = _make_cert(60)
    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value.__enter__ = lambda s: mock_ssock
    mock_ctx.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)
    mock_sock = MagicMock()
    with patch("ssl.create_default_context", return_value=mock_ctx), \
         patch("socket.create_connection", return_value=MagicMock(
             __enter__=lambda s: mock_sock, __exit__=MagicMock(return_value=False))):
        info = check_cert("example.com", 443)
    assert info.expired is False
    assert info.days_remaining >= 59
    assert info.subject_cn == "example.com"
    assert "example.com" in info.san


def test_check_cert_expiring_soon():
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = _make_cert(5)
    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value.__enter__ = lambda s: mock_ssock
    mock_ctx.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)
    mock_sock = MagicMock()
    with patch("ssl.create_default_context", return_value=mock_ctx), \
         patch("socket.create_connection", return_value=MagicMock(
             __enter__=lambda s: mock_sock, __exit__=MagicMock(return_value=False))):
        info = check_cert("example.com", 443)
    assert info.days_remaining <= 6
    assert info.expired is False


def test_check_cert_expired():
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = _make_cert(-1)
    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value.__enter__ = lambda s: mock_ssock
    mock_ctx.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)
    mock_sock = MagicMock()
    with patch("ssl.create_default_context", return_value=mock_ctx), \
         patch("socket.create_connection", return_value=MagicMock(
             __enter__=lambda s: mock_sock, __exit__=MagicMock(return_value=False))):
        info = check_cert("example.com", 443)
    assert info.expired is True
    assert info.days_remaining is not None and info.days_remaining < 0


def test_check_cert_connection_error():
    with patch("socket.create_connection", side_effect=OSError("refused")):
        info = check_cert("unreachable.invalid", 443)
    assert info.error is not None
    assert info.expired is False
    assert info.days_remaining is None
