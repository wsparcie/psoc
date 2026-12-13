"""Finding SLA tracking.

Default SLA limits (days to fix by severity):
  critical: 7
  high: 30
  medium: 90
  low: 365

Configurable via env SLA_CRITICAL_DAYS, SLA_HIGH_DAYS, etc.

sla_status(finding) returns SLAStatus with days_remaining and breached flag.
get_breached_findings(session) returns all open/inprogress findings past SLA.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding


def _sla_days() -> dict[str, int]:
    return {
        "critical": int(os.environ.get("SLA_CRITICAL_DAYS", "7")),
        "high": int(os.environ.get("SLA_HIGH_DAYS", "30")),
        "medium": int(os.environ.get("SLA_MEDIUM_DAYS", "90")),
        "low": int(os.environ.get("SLA_LOW_DAYS", "365")),
    }


@dataclass
class SLAStatus:
    finding_id: int
    severity: str
    sla_days: int
    age_days: int
    days_remaining: int
    breached: bool
    due_at: datetime


def sla_status(finding: Finding, now: datetime | None = None) -> SLAStatus:
    now = now or datetime.now(timezone.utc)
    sla = _sla_days()
    sev = finding.severity.value if finding.severity else "medium"
    limit = sla.get(sev, 90)
    created = finding.created_at or now
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    due_at = created + timedelta(days=limit)
    age_days = (now - created).days
    days_remaining = (due_at - now).days
    return SLAStatus(
        finding_id=finding.id,
        severity=sev,
        sla_days=limit,
        age_days=age_days,
        days_remaining=days_remaining,
        breached=now > due_at,
        due_at=due_at,
    )


def get_breached_findings(session: Session) -> list[tuple[Finding, SLAStatus]]:
    """Return (finding, sla_status) pairs for all breached open findings."""
    rows = session.execute(
        select(Finding).where(Finding.status.in_(["open", "in_progress"]))
    ).scalars().all()
    now = datetime.now(timezone.utc)
    return [(f, sla_status(f, now)) for f in rows if sla_status(f, now).breached]
