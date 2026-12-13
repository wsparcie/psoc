"""Change-window enforcement.

A ChangeWindow defines a recurring time window (cron-style) during which
scans and actuators are ALLOWED.  Outside of active windows, scans and
actuators raise ChangeWindowBlocked.

Stored as: name, cron expression (5-field), duration_minutes, enabled.
Active if: enabled AND current time falls within any window's start + duration.

No dependency on external cron library — uses a minimal parser for
standard 5-field expressions (minute hour dom month dow).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable


class ChangeWindowBlocked(Exception):
    """Raised when an operation is attempted outside any active change window."""


def _field_matches(field: str, value: int, lo: int, hi: int) -> bool:
    """Return True if value matches a single cron field."""
    if field == "*":
        return True
    for part in field.split(","):
        if "/" in part:
            range_part, step_str = part.split("/", 1)
            step = int(step_str)
            if range_part == "*":
                start, end = lo, hi
            elif "-" in range_part:
                start, end = (int(x) for x in range_part.split("-", 1))
            else:
                start = int(range_part)
                end = hi
            if start <= value <= end and (value - start) % step == 0:
                return True
        elif "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            if start <= value <= end:
                return True
        else:
            if int(part) == value:
                return True
    return False


def cron_matches(cron: str, dt: datetime) -> bool:
    """Return True if dt matches the 5-field cron expression."""
    parts = cron.strip().split()
    if len(parts) != 5:
        return False
    minute, hour, dom, month, dow = parts
    return (
        _field_matches(minute, dt.minute, 0, 59)
        and _field_matches(hour, dt.hour, 0, 23)
        and _field_matches(dom, dt.day, 1, 31)
        and _field_matches(month, dt.month, 1, 12)
        and _field_matches(dow, dt.weekday(), 0, 6)  # 0=Mon per Python
    )


def is_window_active(cron: str, duration_minutes: int, now: datetime) -> bool:
    """Return True if now falls within the window that started at cron."""
    from datetime import timedelta
    # Check if any minute within [now - duration + 1, now] had cron fire
    for offset in range(duration_minutes):
        candidate = now.replace(second=0, microsecond=0) - timedelta(minutes=offset)
        if cron_matches(cron, candidate):
            return True
    return False


def check_window_active(windows: Iterable, now: datetime | None = None) -> None:
    """Raise ChangeWindowBlocked if no enabled window is currently active.

    windows: iterable of ChangeWindow ORM objects.
    Pass now for testing; defaults to UTC now.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    for w in windows:
        if not w.enabled:
            continue
        if is_window_active(w.cron, w.duration_minutes, now):
            return
    raise ChangeWindowBlocked("No active change window — operation blocked")
