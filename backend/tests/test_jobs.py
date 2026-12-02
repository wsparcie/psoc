"""Tests for the job queue, worker scope re-check and live logs."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.jobs.runner import CommandTimeout, CompletedProcess
from app.jobs.service import cancel, enqueue, run_job
from app.jobs.tools import ToolSpec
from app.main import create_app
from app.models import AuditLog, Job, JobLog, ScanStatus, Scope, ScopeKind
from app.scope import OutOfScope
from app.security import hash_password

PASSWORD = "jobs-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


def fake_argv(job: Job) -> list[str]:
    return ["fake-tool", job.target]


FAKE_TOOL = ToolSpec(name="fake", argv=fake_argv, parse=None)
FAKE_TOOLS = {"fake": FAKE_TOOL}


class FakeRunner:
    def __init__(self, returncode=0, lines=(), error=None):
        self.called = False
        self.argv = None
        self.returncode = returncode
        self.lines = list(lines)
        self.error = error

    def run(self, argv, *, timeout, on_line, should_cancel):
        self.called = True
        self.argv = argv
        if self.error is not None:
            raise self.error
        for stream, line in self.lines:
            on_line(stream, line)
        return CompletedProcess(self.returncode, "out", "err")


class JobsTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="example.test"))
            session.commit()

        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(settings, db_factory=self.Session, tools=FAKE_TOOLS)
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _jobs(self):
        with self.Session() as session:
            return session.execute(select(Job)).scalars().all()

    def _actions(self):
        with self.Session() as session:
            return [a.action for a in session.execute(select(AuditLog)).scalars()]

    def test_enqueue_denies_out_of_scope(self):
        with self.Session() as session:
            with self.assertRaises(OutOfScope):
                enqueue(session, tool="fake", target="evil.test", tools=FAKE_TOOLS)
        self.assertEqual(self._jobs(), [])
        self.assertIn("job.enqueue.denied", self._actions())

    def test_enqueue_in_scope_creates_pending_job(self):
        with self.Session() as session:
            job = enqueue(
                session, tool="fake", target="https://example.test/x", tools=FAKE_TOOLS
            )
        self.assertEqual(job.target, "example.test")
        self.assertEqual(job.status, ScanStatus.pending)
        self.assertIn("job.enqueue", self._actions())

    def test_api_create_out_of_scope_403(self):
        response = self.client.post("/jobs", json={"tool": "fake", "target": "evil.test"})
        self.assertEqual(response.status_code, 403)

    def test_api_create_unknown_tool_400(self):
        response = self.client.post(
            "/jobs", json={"tool": "nope", "target": "example.test"}
        )
        self.assertEqual(response.status_code, 400)

    def test_api_create_in_scope(self):
        response = self.client.post(
            "/jobs", json={"tool": "fake", "target": "https://example.test/"}
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["status"], "pending")

    def test_worker_runs_in_scope_job_and_logs(self):
        with self.Session() as session:
            job = enqueue(session, tool="fake", target="example.test", tools=FAKE_TOOLS)
            job_id = job.id

        runner = FakeRunner(lines=[("stdout", "line one"), ("stderr", "line two")])
        result = run_job(self.Session, job_id, runner=runner, tools=FAKE_TOOLS)

        self.assertTrue(runner.called)
        self.assertEqual(runner.argv, ["fake-tool", "example.test"])
        self.assertEqual(result.status, ScanStatus.completed)
        with self.Session() as session:
            messages = [log.message for log in session.execute(select(JobLog)).scalars()]
        self.assertEqual(messages, ["line one", "line two"])

    def test_worker_never_runs_out_of_scope_job(self):
        with self.Session() as session:
            job = Job(tool="fake", target="evil.test", status=ScanStatus.pending)
            session.add(job)
            session.commit()
            job_id = job.id

        runner = FakeRunner()
        result = run_job(self.Session, job_id, runner=runner, tools=FAKE_TOOLS)

        self.assertFalse(runner.called)
        self.assertEqual(result.status, ScanStatus.cancelled)
        with self.Session() as session:
            messages = [log.message for log in session.execute(select(JobLog)).scalars()]
        self.assertIn("refused: target out of scope", messages)
        self.assertIn("job.refused", self._actions())

    def test_worker_rechecks_scope_after_enqueue(self):
        with self.Session() as session:
            job = enqueue(session, tool="fake", target="example.test", tools=FAKE_TOOLS)
            job_id = job.id
            session.query(Scope).delete()
            session.commit()

        runner = FakeRunner()
        result = run_job(self.Session, job_id, runner=runner, tools=FAKE_TOOLS)
        self.assertFalse(runner.called)
        self.assertEqual(result.status, ScanStatus.cancelled)

    def test_timeout_marks_failed(self):
        with self.Session() as session:
            job = enqueue(
                session, tool="fake", target="example.test", timeout_seconds=1, tools=FAKE_TOOLS
            )
            job_id = job.id

        runner = FakeRunner(error=CommandTimeout("timed out"))
        result = run_job(self.Session, job_id, runner=runner, tools=FAKE_TOOLS)
        self.assertEqual(result.status, ScanStatus.failed)
        self.assertEqual(result.error, "timed out")

    def test_cancel_pending_job(self):
        with self.Session() as session:
            job = enqueue(session, tool="fake", target="example.test", tools=FAKE_TOOLS)
            cancelled = cancel(session, job.id, actor="admin")
        self.assertEqual(cancelled.status, ScanStatus.cancelled)

    def test_sse_stream_contains_logs_and_done(self):
        with self.Session() as session:
            job = enqueue(session, tool="fake", target="example.test", tools=FAKE_TOOLS)
            job_id = job.id
        run_job(
            self.Session,
            job_id,
            runner=FakeRunner(lines=[("stdout", "hello")]),
            tools=FAKE_TOOLS,
        )

        response = self.client.get(f"/jobs/{job_id}/events")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/event-stream", response.headers["content-type"])
        body = response.text
        self.assertIn("event: log", body)
        self.assertIn("hello", body)
        self.assertIn("event: done", body)
        self.assertIn("completed", body)


if __name__ == "__main__":
    unittest.main()
