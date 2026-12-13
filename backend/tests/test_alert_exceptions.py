"""Tests for alert exception matching engine."""

from __future__ import annotations

import pytest

from app.soc.exceptions import _matches_value


# ---------------------------------------------------------------------------
# _matches_value unit tests (no DB)
# ---------------------------------------------------------------------------

def test_exact_match():
    assert _matches_value("10.0.1.5", "10.0.1.5", "source_ip") is True
    assert _matches_value("10.0.1.5", "10.0.1.6", "source_ip") is False


def test_cidr_match():
    assert _matches_value("10.0.1.5", "10.0.0.0/8", "source_ip") is True
    assert _matches_value("192.168.1.1", "10.0.0.0/8", "source_ip") is False


def test_cidr_exact_host():
    assert _matches_value("10.0.1.5", "10.0.1.5/32", "source_ip") is True


def test_glob_wildcard():
    assert _matches_value("Failed password for root", "Failed password*", "title") is True
    assert _matches_value("Successful login", "Failed*", "title") is False


def test_glob_question_mark():
    assert _matches_value("VLAN10", "VLAN1?", "source") is True


def test_case_insensitive():
    assert _matches_value("SURICATA", "suricata", "source") is True


def test_non_ip_field_no_cidr():
    # CIDR pattern on non-IP field: treated as exact/glob, not CIDR
    assert _matches_value("10.0.0.1", "10.0.0.0/8", "title") is False


def test_non_ip_cidr_field_glob():
    # Wildcard in title field still works
    assert _matches_value("CVE-2024-1234 found", "CVE-*", "title") is True


# ---------------------------------------------------------------------------
# Integration: apply_exceptions with a real model (using unittest.mock)
# ---------------------------------------------------------------------------

from unittest.mock import MagicMock, patch
from datetime import datetime, timezone

from app.soc.exceptions import apply_exceptions


def _make_exc(field: str, value: str, rule_id: str | None = None) -> MagicMock:
    exc = MagicMock()
    exc.rule_id = rule_id
    exc.field = field
    exc.value = value
    exc.enabled = True
    exc.expires_at = None
    exc.suppressed_count = 0
    return exc


def _make_alert_model(source_ip: str = "10.0.1.5", source: str = "suricata") -> MagicMock:
    a = MagicMock()
    a.rule_id = "100600"
    a.source = source
    a.suppressed = False
    return a


def test_apply_suppresses_matching():
    exc = _make_exc("source_ip", "10.0.0.0/8")
    alert = _make_alert_model()
    record = {"source_ip": "10.0.1.5"}
    with patch("app.soc.exceptions._get_active_exceptions", return_value=[exc]):
        suppressed = apply_exceptions(MagicMock(), alert, record)
    assert suppressed is True
    assert alert.suppressed is True
    assert exc.suppressed_count == 1


def test_apply_no_match():
    exc = _make_exc("source_ip", "192.168.0.0/16")
    alert = _make_alert_model()
    record = {"source_ip": "10.0.1.5"}
    with patch("app.soc.exceptions._get_active_exceptions", return_value=[exc]):
        suppressed = apply_exceptions(MagicMock(), alert, record)
    assert suppressed is False
    assert alert.suppressed is False


def test_apply_rule_filter_mismatch():
    exc = _make_exc("source_ip", "10.0.0.0/8", rule_id="99999")
    alert = _make_alert_model()
    record = {"source_ip": "10.0.1.5"}
    with patch("app.soc.exceptions._get_active_exceptions", return_value=[exc]):
        suppressed = apply_exceptions(MagicMock(), alert, record)
    assert suppressed is False


def test_apply_rule_filter_match():
    exc = _make_exc("source_ip", "10.0.0.0/8", rule_id="100600")
    alert = _make_alert_model()
    record = {"source_ip": "10.0.1.5"}
    with patch("app.soc.exceptions._get_active_exceptions", return_value=[exc]):
        suppressed = apply_exceptions(MagicMock(), alert, record)
    assert suppressed is True
