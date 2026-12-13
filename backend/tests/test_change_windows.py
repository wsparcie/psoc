"""Change-window enforcement tests."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.windows.enforce import (
    _field_matches,
    cron_matches,
    is_window_active,
    check_window_active,
    ChangeWindowBlocked,
)


def _dt(hour: int, minute: int, day: int = 1, month: int = 6, weekday: int = 0) -> datetime:
    # weekday: 0=Mon in Python
    # Build a fixed date where weekday matches: 2026-06-01 is a Monday
    # We'll just set it to 2026-06-{day}
    return datetime(2026, month, day, hour, minute, tzinfo=timezone.utc)


def test_field_star():
    assert _field_matches("*", 30, 0, 59)


def test_field_exact():
    assert _field_matches("5", 5, 0, 59)
    assert not _field_matches("5", 6, 0, 59)


def test_field_range():
    assert _field_matches("2-4", 3, 0, 6)
    assert not _field_matches("2-4", 5, 0, 6)


def test_field_step():
    assert _field_matches("*/15", 0, 0, 59)
    assert _field_matches("*/15", 15, 0, 59)
    assert not _field_matches("*/15", 16, 0, 59)


def test_cron_matches_exact():
    # "0 2 * * 0" = 02:00 on Sundays (weekday 6 in Python)
    dt = datetime(2026, 6, 7, 2, 0, tzinfo=timezone.utc)  # 2026-06-07 is a Sunday
    assert cron_matches("0 2 * * 6", dt)


def test_cron_no_match():
    dt = datetime(2026, 6, 7, 3, 0, tzinfo=timezone.utc)
    assert not cron_matches("0 2 * * 6", dt)


def test_is_window_active_at_start():
    dt = datetime(2026, 6, 1, 2, 0, tzinfo=timezone.utc)
    assert is_window_active("0 2 * * *", 60, dt)


def test_is_window_active_mid():
    dt = datetime(2026, 6, 1, 2, 30, tzinfo=timezone.utc)
    assert is_window_active("0 2 * * *", 60, dt)


def test_is_window_not_active_after():
    dt = datetime(2026, 6, 1, 3, 1, tzinfo=timezone.utc)
    assert not is_window_active("0 2 * * *", 60, dt)


class _Window:
    def __init__(self, cron, duration, enabled=True):
        self.cron = cron
        self.duration_minutes = duration
        self.enabled = enabled


def test_check_window_active_ok():
    dt = datetime(2026, 6, 1, 2, 0, tzinfo=timezone.utc)
    check_window_active([_Window("0 2 * * *", 60)], now=dt)  # no exception


def test_check_window_blocked():
    dt = datetime(2026, 6, 1, 4, 0, tzinfo=timezone.utc)
    with pytest.raises(ChangeWindowBlocked):
        check_window_active([_Window("0 2 * * *", 60)], now=dt)


def test_check_window_disabled_ignored():
    dt = datetime(2026, 6, 1, 2, 0, tzinfo=timezone.utc)
    with pytest.raises(ChangeWindowBlocked):
        check_window_active([_Window("0 2 * * *", 60, enabled=False)], now=dt)


def test_check_window_no_windows_blocked():
    with pytest.raises(ChangeWindowBlocked):
        check_window_active([], now=datetime.now(timezone.utc))
