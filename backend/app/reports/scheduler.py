"""Scheduled report delivery: generate and email markdown/PDF reports."""

import os
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import db
from app.config import Settings
from app.models import ReportRun, ReportSchedule
from app.reports.mailer import SmtpMailer
from app.reports.markdown import build_markdown
from app.reports.pdf import build_pdf

FORMATS = {"markdown", "pdf"}


def _aware(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def generate(session: Session, report_format: str) -> bytes:
    if report_format == "pdf":
        return build_pdf(session)
    return build_markdown(session).encode("utf-8")


def run_schedule(
    session: Session, schedule: ReportSchedule, mailer, now: datetime
) -> ReportRun:
    payload = generate(session, schedule.format)
    subject = f"soc-center {schedule.format} report"
    text = f"Attached is the scheduled soc-center findings report ({schedule.name})."
    try:
        mailer.send_report(
            list(schedule.recipients), subject, text, schedule.format, payload
        )
        status, error = "sent", None
    except Exception as exc:  # a failing send must not stop the scheduler
        status, error = "failed", str(exc)
    schedule.last_run_at = now
    run = ReportRun(
        schedule_id=schedule.id,
        format=schedule.format,
        recipients=list(schedule.recipients),
        status=status,
        error=error,
        sent_at=now,
    )
    session.add(run)
    return run


def run_due(
    session_factory: sessionmaker[Session], mailer, now: datetime | None = None
) -> list[ReportRun]:
    now = now or datetime.now(timezone.utc)
    with session_factory() as session:
        schedules = (
            session.execute(
                select(ReportSchedule).where(ReportSchedule.enabled.is_(True))
            )
            .scalars()
            .all()
        )
        due = []
        for schedule in schedules:
            last = _aware(schedule.last_run_at)
            if last is None or now - last >= timedelta(seconds=schedule.interval_seconds):
                due.append(schedule)
        runs = [run_schedule(session, schedule, mailer, now) for schedule in due]
        session.commit()
        return runs


def main() -> None:
    settings = Settings.from_env()
    session_factory = db.session_factory(settings.database_url)
    mailer = SmtpMailer.from_env()
    interval = int(os.environ.get("REPORT_SCHEDULER_INTERVAL", "60"))
    while True:
        run_due(session_factory, mailer)
        time.sleep(interval)


if __name__ == "__main__":
    main()
