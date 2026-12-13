"""Scheduled report delivery integration tests (SmtpMailer + scheduler wiring)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import ReportSchedule
from app.reports.scheduler import run_due


class _FakeMailer:
    configured = True

    def __init__(self):
        self.sent = []

    def send_report(self, recipients, subject, text, fmt, payload):
        self.sent.append({"recipients": recipients, "fmt": fmt})


class _BrokenMailer:
    configured = True

    def send_report(self, recipients, subject, text, fmt, payload):
        raise OSError("smtp down")


def _make_session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def test_run_due_sends_overdue_schedule():
    factory = _make_session_factory()
    mailer = _FakeMailer()
    with factory() as session:
        schedule = ReportSchedule(
            name="daily",
            format="markdown",
            recipients=["ops@example.com"],
            interval_seconds=86400,
            last_run_at=datetime.now(timezone.utc) - timedelta(days=2),
        )
        session.add(schedule)
        session.commit()
    runs = run_due(factory, mailer, now=datetime.now(timezone.utc))
    assert len(runs) == 1
    assert runs[0].status == "sent"
    assert len(mailer.sent) == 1


def test_run_due_skips_recent_schedule():
    factory = _make_session_factory()
    mailer = _FakeMailer()
    with factory() as session:
        schedule = ReportSchedule(
            name="fresh",
            format="markdown",
            recipients=["ops@example.com"],
            interval_seconds=86400,
            last_run_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )
        session.add(schedule)
        session.commit()
    runs = run_due(factory, mailer, now=datetime.now(timezone.utc))
    assert runs == []
    assert mailer.sent == []


def test_run_due_broken_mailer_records_failure():
    factory = _make_session_factory()
    mailer = _BrokenMailer()
    with factory() as session:
        schedule = ReportSchedule(
            name="broken",
            format="markdown",
            recipients=["ops@example.com"],
            interval_seconds=60,
            last_run_at=None,
        )
        session.add(schedule)
        session.commit()
    runs = run_due(factory, mailer, now=datetime.now(timezone.utc))
    assert len(runs) == 1
    assert runs[0].status == "failed"
    assert "smtp down" in runs[0].error


def test_run_due_no_schedules_returns_empty():
    factory = _make_session_factory()
    mailer = _FakeMailer()
    runs = run_due(factory, mailer, now=datetime.now(timezone.utc))
    assert runs == []
