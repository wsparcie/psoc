"""HIBP k-anonymity tests (no real HTTP calls)."""

from __future__ import annotations

import hashlib
import pytest
from unittest.mock import MagicMock, patch

from app.hibp.pwned import check_password, _sha1, PwnedResult


def _make_range_response(password: str, count: int = 7) -> str:
    """Build a fake HIBP range response that includes the given password."""
    full_hash = hashlib.sha1(password.encode()).hexdigest().upper()
    suffix = full_hash[5:]
    return f"{suffix}:{count}\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1"


def test_sha1_is_uppercase_hex():
    result = _sha1("test")
    assert len(result) == 40
    assert result == result.upper()


def test_found_in_breach():
    password = "password123"
    mock_resp = MagicMock()
    mock_resp.text = _make_range_response(password, 999)
    with patch("httpx.get", return_value=mock_resp):
        result = check_password(password)
    assert result.pwned_count == 999
    assert result.checked is True
    assert len(result.hash_prefix) == 5


def test_not_found_returns_zero():
    mock_resp = MagicMock()
    # Response contains other suffixes but not ours
    mock_resp.text = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:5\n"
    with patch("httpx.get", return_value=mock_resp):
        result = check_password("unique-not-in-db-xyzzy123")
    assert result.pwned_count == 0
    assert result.checked is True


def test_api_failure_returns_unchecked():
    with patch("httpx.get", side_effect=Exception("network error")):
        result = check_password("somepassword")
    assert result.pwned_count == 0
    assert result.checked is False


def test_only_prefix_sent_not_full_hash():
    """Verify only the first 5 chars are in the URL."""
    password = "hunter2"
    full_hash = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = full_hash[:5]
    suffix = full_hash[5:]
    mock_resp = MagicMock()
    mock_resp.text = f"{suffix}:3\n"
    captured_url = []
    def fake_get(url, **kwargs):
        captured_url.append(url)
        return mock_resp
    with patch("httpx.get", side_effect=fake_get):
        check_password(password)
    assert prefix in captured_url[0]
    assert suffix not in captured_url[0]
    assert full_hash not in captured_url[0]


def test_hash_prefix_in_result():
    password = "abc"
    expected_prefix = hashlib.sha1(b"abc").hexdigest().upper()[:5]
    mock_resp = MagicMock()
    mock_resp.text = ""
    with patch("httpx.get", return_value=mock_resp):
        result = check_password(password)
    assert result.hash_prefix == expected_prefix
