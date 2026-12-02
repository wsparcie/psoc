"""Tests for the WPScan worker, gated on detected WordPress."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.jobs.runner import CompletedProcess
from app.jobs.scanners import default_tools
from app.jobs.service import enqueue, run_job
from app.jobs.tools import ToolPreconditionError
from app.main import create_app
from app.models import Asset, AssetKind, Finding, Job, ScanStatus, Scope, ScopeKind
from app.security import hash_password

PASSWORD = "wpscan-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

WPSCAN_OUTPUT = """{
  "version": {
    "vulnerabilities": [
      {"title": "WP Core XSS", "references": {"cve": ["CVE-2023-1111"]}, "cvss": {"score": 8.1}}
    ]
  },
  "plugins": {
    "akismet": {
      "vulnerabilities": [
        {"title": "Akismet SQL injection", "references": {"cve": ["CVE-2023-2222"]}, "cvss": {"score": 9.8}}
      ]
    }
  },
  "themes": {}
}"""


class FixtureRunner:
    def __init__(self, output):
        self.output = output
        self.called = False

    def run(self, argv, *, timeout, on_line, should_cancel, stdin=None):
        self.called = True
        for line in self.output.splitlines():
            on_line("stdout", line)
        return CompletedProcess(0, self.output, "")


class WpscanTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="*.lab.test"))
            session.commit()

        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(settings, db_factory=self.Session)
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _detect_wordpress(self, target="wp.lab.test"):
        with self.Session() as session:
            session.add(
                Asset(
                    kind=AssetKind.url,
                    value=f"https://{target}",
                    technologies=["WordPress", "PHP"],
                )
            )
            session.commit()

    def test_enqueue_blocks_non_wordpress(self):
        with self.Session() as session:
            with self.assertRaises(ToolPreconditionError):
                enqueue(session, tool="wpscan", target="a.lab.test", tools=default_tools())
        with self.Session() as session:
            self.assertEqual(session.execute(select(Job)).scalars().all(), [])

    def test_api_returns_409_for_non_wordpress(self):
        response = self.client.post(
            "/jobs", json={"tool": "wpscan", "target": "a.lab.test"}
        )
        self.assertEqual(response.status_code, 409)

    def test_worker_refuses_non_wordpress(self):
        with self.Session() as session:
            job = Job(tool="wpscan", target="a.lab.test", status=ScanStatus.pending)
            session.add(job)
            session.commit()
            job_id = job.id

        runner = FixtureRunner(WPSCAN_OUTPUT)
        result = run_job(self.Session, job_id, runner=runner, tools=default_tools())
        self.assertFalse(runner.called)
        self.assertEqual(result.status, ScanStatus.cancelled)

    def test_runs_on_detected_wordpress_and_writes_findings(self):
        self._detect_wordpress()
        with self.Session() as session:
            job = enqueue(session, tool="wpscan", target="wp.lab.test", tools=default_tools())
            job_id = job.id

        runner = FixtureRunner(WPSCAN_OUTPUT)
        result = run_job(self.Session, job_id, runner=runner, tools=default_tools())

        self.assertTrue(runner.called)
        self.assertEqual(result.status, ScanStatus.completed)
        with self.Session() as session:
            findings = {f.title: f for f in session.execute(select(Finding)).scalars()}
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings["WP Core XSS"].severity.value, "high")
        self.assertEqual(
            findings["Akismet SQL injection"].severity.value, "critical"
        )


if __name__ == "__main__":
    unittest.main()
