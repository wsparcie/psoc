"""Alert exception matching engine.

Loads active (non-expired, enabled) exceptions and applies them to alert dicts.
Matching supports:
  - Exact string match
  - Glob (* wildcard)
  - CIDR range (for IP fields: source_ip, dest_ip)

A suppressed alert gets suppressed=True set on its model; it stays in the DB
but is excluded from default list views. The exception's suppressed_count is
incremented.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AlertException


def _get_active_exceptions(session: Session) -> list[AlertException]:
    now = datetime.now(timezone.utc)
    q = select(AlertException).where(AlertException.enabled == True)  # noqa: E712
    rows = session.execute(q).scalars().all()
    return [e for e in rows if e.expires_at is None or e.expires_at > now]


def _get_field(alert_dict: dict, field: str) -> str | None:
    val = alert_dict.get(field)
    if val is None:
        raw = alert_dict.get("raw") or {}
        val = raw.get(field)
    return str(val) if val is not None else None


def _matches_value(actual: str, pattern: str, field: str) -> bool:
    # CIDR match for IP fields
    if field in ("source_ip", "dest_ip", "host"):
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            addr = ipaddress.ip_address(actual)
            return addr in net
        except ValueError:
            pass
    # Glob / exact
    return fnmatch.fnmatch(actual.lower(), pattern.lower())


def apply_exceptions(session: Session, alert: Alert, alert_dict: dict) -> bool:
    """Check alert against all active exceptions. If matched, mark suppressed.

    Returns True if the alert was suppressed.
    """
    exceptions = _get_active_exceptions(session)
    for exc in exceptions:
        # Rule filter
        if exc.rule_id and exc.rule_id != (alert.rule_id or alert.source):
            continue
        actual = _get_field(alert_dict, exc.field)
        if actual is None:
            continue
        if _matches_value(actual, exc.value, exc.field):
            alert.suppressed = True
            exc.suppressed_count = (exc.suppressed_count or 0) + 1
            return True
    return False
