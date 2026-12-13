"""ICT supplier register tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.suppliers.api import _next_review, REVIEW_INTERVALS


def test_next_review_critical():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    result = _next_review("critical", now)
    assert result == now + timedelta(days=90)


def test_next_review_low():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    result = _next_review("low", now)
    assert result == now + timedelta(days=730)


def test_all_tiers_have_intervals():
    for tier in ("critical", "high", "medium", "low"):
        assert tier in REVIEW_INTERVALS
        assert REVIEW_INTERVALS[tier] > 0


def test_critical_reviewed_more_often_than_low():
    assert REVIEW_INTERVALS["critical"] < REVIEW_INTERVALS["low"]


def test_overdue_check():
    from app.suppliers.api import _supplier_dict
    from unittest.mock import MagicMock
    s = MagicMock()
    past = datetime.now(timezone.utc) - timedelta(days=1)
    future = datetime.now(timezone.utc) + timedelta(days=1)
    s.next_review_at = past
    s.last_reviewed_at = None
    s.created_at = datetime.now(timezone.utc)
    result = _supplier_dict(s)
    assert result["overdue"] is True

    s.next_review_at = future
    result2 = _supplier_dict(s)
    assert result2["overdue"] is False


def test_overdue_none_next_review():
    from app.suppliers.api import _supplier_dict
    from unittest.mock import MagicMock
    s = MagicMock()
    s.next_review_at = None
    s.last_reviewed_at = None
    s.created_at = datetime.now(timezone.utc)
    result = _supplier_dict(s)
    assert result["overdue"] is False
