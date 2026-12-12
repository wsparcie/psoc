"""Tests for scheduled report delivery (scheduler + SMTP mailer)."""

import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import ReportRun, ReportSchedule
from app.reports.scheduler import run_due
from app.security import hash_password

PASSWORD = "reports-password"
PASSWORD_HASH = hash_password(PASSWORD)


class FakeMailer:
    def __init__(self):
        self.configured = True
        self.calls = []

    def send_report(self, recipients, subject, text, report_format, payload):
        self.calls.append((recipients, subject, report_format, payload))
        return None


class BrokenMailer(FakeMailer):
    def send_report(self, recipients, subject, text, report_format, payload):
        raise RuntimeError("smtp down")


class UnconfiguredMailer:
    configured = False


class ReportScheduleTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.mailer = FakeMailer()
        self.app = create_app(
            settings, db_factory=self.Session, remediation_vcs=None, mailer=self.mailer
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _create(self, **overrides):
        payload = {
            "name": "Weekly",
            "format": "markdown",
            "recipients": ["analyst@lab.test"],
            "interval_seconds": 86400,
        }
        payload.update(overrides)
        return self.client.post("/report-schedules", json=payload)

    def test_create_list_run_and_delete(self):
        created = self._create()
        self.assertEqual(created.status_code, 201, created.text)
        schedule = created.json()
        self.assertEqual(schedule["format"], "markdown")

        listed = self.client.get("/report-schedules")
        self.assertEqual([row["name"] for row in listed.json()], ["Weekly"])

        run = self.client.post(f"/report-schedules/{schedule['id']}/run")
        self.assertEqual(run.status_code, 200, run.text)
        self.assertEqual(run.json()["status"], "sent")
        self.assertEqual(len(self.mailer.calls), 1)
        self.assertEqual(self.mailer.calls[0][2], "markdown")
        self.assertTrue(self.mailer.calls[0][3])

        runs = self.client.get("/report-runs")
        self.assertEqual(runs.json()[0]["recipients"], ["analyst@lab.test"])

        self.assertEqual(
            self.client.delete(f"/report-schedules/{schedule['id']}").status_code, 204
        )

    def test_validation(self):
        self.assertEqual(self._create(format="docx").status_code, 422)
        self.assertEqual(self._create(recipients=[]).status_code, 422)

    def test_run_now_requires_smtp(self):
        app = create_app(
            self.app.state.settings,
            db_factory=self.Session,
            remediation_vcs=None,
            mailer=UnconfiguredMailer(),
        )
        client = TestClient(app)
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        schedule = self._create().json()
        response = client.post(f"/report-schedules/{schedule['id']}/run")
        self.assertEqual(response.status_code, 503)


class SchedulerTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _schedule(self, last_run_at, interval=3600):
        with self.Session() as session:
            schedule = ReportSchedule(
                name="s",
                format="markdown",
                recipients=["a@b"],
                interval_seconds=interval,
                last_run_at=last_run_at,
            )
            session.add(schedule)
            session.commit()
            return schedule.id

    def test_only_due_schedules_run(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        due_id = self._schedule(None)
        fresh_id = self._schedule(now)

        mailer = FakeMailer()
        runs = run_due(self.Session, mailer, now=now)

        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0].status, "sent")
        self.assertEqual(len(mailer.calls), 1)
        with self.Session() as session:
            due = session.get(ReportSchedule, due_id)
            self.assertEqual(due.last_run_at.replace(tzinfo=timezone.utc), now)
            fresh = session.get(ReportSchedule, fresh_id)
            self.assertEqual(fresh.last_run_at.replace(tzinfo=timezone.utc), now)
            self.assertEqual(session.execute(select(ReportRun)).scalars().all()[0].status, "sent")

    def test_failed_send_is_recorded(self):
        schedule_id = self._schedule(None)
        runs = run_due(self.Session, BrokenMailer(), now=datetime.now(timezone.utc))
        self.assertEqual(runs[0].status, "failed")
        self.assertIn("smtp down", runs[0].error or "")
        with self.Session() as session:
            self.assertIsNotNone(session.get(ReportSchedule, schedule_id).last_run_at)


if __name__ == "__main__":
    unittest.main()
