"""Finding SLA tracking tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.soc.sla import sla_status, SLAStatus


def _finding(severity_str: str, age_days: int) -> MagicMock:
    f = MagicMock()
    f.id = 1
    sev = MagicMock()
    sev.value = severity_str
    f.severity = sev
    f.created_at = datetime.now(timezone.utc) - timedelta(days=age_days)
    f.status = "open"
    return f


def test_critical_not_breached():
    f = _finding("critical", age_days=3)
    s = sla_status(f)
    assert s.sla_days == 7
    assert s.breached is False
    assert s.days_remaining > 0


def test_critical_breached():
    f = _finding("critical", age_days=10)
    s = sla_status(f)
    assert s.breached is True
    assert s.days_remaining < 0


def test_high_sla():
    f = _finding("high", age_days=29)
    s = sla_status(f)
    assert s.sla_days == 30
    assert s.breached is False


def test_high_breached():
    f = _finding("high", age_days=31)
    s = sla_status(f)
    assert s.breached is True


def test_medium_sla():
    f = _finding("medium", age_days=89)
    s = sla_status(f)
    assert s.breached is False


def test_low_sla():
    f = _finding("low", age_days=364)
    s = sla_status(f)
    assert s.sla_days == 365
    assert s.breached is False


def test_age_days_calculated():
    f = _finding("high", age_days=15)
    s = sla_status(f)
    assert s.age_days == 15


def test_due_at_correct():
    f = _finding("critical", age_days=0)
    s = sla_status(f)
    # due_at should be ~7 days from now
    expected = f.created_at + timedelta(days=7)
    diff = abs((s.due_at - expected).total_seconds())
    assert diff < 2  # within 2 seconds
