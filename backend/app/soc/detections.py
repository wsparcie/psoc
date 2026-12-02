"""Detection-test evaluation against ingested alerts (no active exploitation).

A test only runs when it is marked safe and a human explicitly approves the run.
It then checks whether an alert with the matching MITRE technique arrived inside
the time window; nothing is executed against a target.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, DetectionRun, DetectionTest


class UnsafeTest(ValueError):
    pass


class ApprovalRequired(PermissionError):
    pass


def _aware(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def run_detection(
    session: Session,
    test: DetectionTest,
    *,
    approved: bool,
    approved_by: str,
    since: datetime | None = None,
    window_seconds: int = 3600,
    now: datetime | None = None,
) -> DetectionRun:
    if not test.safe:
        raise UnsafeTest("test is not marked safe")
    if not approved:
        raise ApprovalRequired("explicit human approval required")

    now = now or datetime.now(timezone.utc)
    start = _aware(since) if since is not None else now - timedelta(seconds=window_seconds)

    matched = None
    for alert in session.execute(select(Alert)).scalars():
        if test.technique_id not in (alert.mitre or []):
            continue
        when = _aware(alert.event_time) or _aware(alert.ingested_at)
        if when is None or when < start:
            continue
        matched = alert
        break

    run = DetectionRun(
        test_id=test.id,
        approved_by=approved_by,
        detected=matched is not None,
        alert_id=matched.id if matched is not None else None,
        ran_at=now,
    )
    session.add(run)
    session.commit()
    session.refresh(run)
    return run
