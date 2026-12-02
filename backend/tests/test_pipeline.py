"""Tests for the recon pipeline, diff and scheduling."""

import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.findings_store import make_fingerprint, upsert_finding
from app.jobs.pipeline import diff, run_pipeline
from app.jobs.scheduler import run_due
from app.main import create_app
from app.models import (
    Asset,
    AssetKind,
    Finding,
    FindingStatus,
    Schedule,
    Scope,
    ScopeKind,
    Severity,
)
from app.security import hash_password

PASSWORD = "pipeline-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


def _ensure_asset(session, kind, value):
    existing = session.execute(
        select(Asset).where(Asset.kind == kind, Asset.value == value)
    ).scalar_one_or_none()
    if existing is None:
        session.add(Asset(kind=kind, value=value))


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add_all(
                [
                    Scope(kind=ScopeKind.allow, value="example.test"),
                    Scope(kind=ScopeKind.allow, value="*.lab.test"),
                ]
            )
            session.commit()

        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(settings, db_factory=self.Session)
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        self.calls = []

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _executor(self):
        def execute(tool, target):
            self.calls.append((tool, target))
            with self.Session() as session:
                if tool == "subfinder":
                    _ensure_asset(session, AssetKind.domain, "a.lab.test")
                    _ensure_asset(session, AssetKind.domain, "b.lab.test")
                elif tool == "dnsx":
                    _ensure_asset(session, AssetKind.host, target)
                elif tool == "httpx":
                    _ensure_asset(session, AssetKind.url, f"https://{target}")
                elif tool == "naabu":
                    _ensure_asset(session, AssetKind.service, f"{target}:80")
                elif tool == "nuclei":
                    upsert_finding(
                        session,
                        fingerprint=make_fingerprint("nuclei", target),
                        title="Finding on " + target,
                        severity=Severity.high,
                        location=target,
                    )
                session.commit()

        return execute

    def _findings(self):
        with self.Session() as session:
            return session.execute(select(Finding)).scalars().all()

    def test_pipeline_runs_stages_in_order(self):
        result = run_pipeline(self.Session, "example.test", self._executor())

        tools = [tool for tool, _ in self.calls]
        self.assertEqual(tools[0], "subfinder")
        self.assertIn("dnsx", tools)
        self.assertIn("httpx", tools)
        self.assertIn("naabu", tools)
        self.assertIn("nmap", tools)
        self.assertIn("nuclei", tools)
        self.assertGreater(result.as_dict()["counts"]["new"], 0)
        self.assertEqual(len(self._findings()), result.as_dict()["counts"]["new"])

    def test_second_run_reopens_fixed_findings(self):
        run_pipeline(self.Session, "example.test", self._executor())
        with self.Session() as session:
            for finding in session.execute(select(Finding)).scalars():
                finding.status = FindingStatus.fixed
            session.commit()

        result = run_pipeline(self.Session, "example.test", self._executor())
        self.assertEqual(result.new, [])
        self.assertGreater(len(result.reopened), 0)
        self.assertEqual(len(result.reopened), len(self._findings()))

    def test_diff_classification(self):
        before = {
            "keep": FindingStatus.new,
            "was_fixed": FindingStatus.fixed,
            "now_fixed": FindingStatus.confirmed,
        }
        after = {
            "keep": FindingStatus.new,
            "was_fixed": FindingStatus.reopened,
            "now_fixed": FindingStatus.fixed,
            "brand_new": FindingStatus.new,
        }
        result = diff(before, after)
        self.assertEqual(result.new, ["brand_new"])
        self.assertEqual(result.reopened, ["was_fixed"])
        self.assertEqual(result.fixed, ["now_fixed"])

    def test_pipeline_endpoint_refuses_out_of_scope(self):
        response = self.client.post("/pipeline/run", json={"seed": "evil.test"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.calls, [])

    def test_schedule_crud(self):
        created = self.client.post(
            "/schedules", json={"seed": "example.test", "interval_seconds": 3600}
        )
        self.assertEqual(created.status_code, 201)
        schedule_id = created.json()["id"]

        listed = self.client.get("/schedules")
        self.assertEqual([s["seed"] for s in listed.json()], ["example.test"])

        deleted = self.client.delete(f"/schedules/{schedule_id}")
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get("/schedules").json(), [])

    def test_schedule_requires_in_scope_seed(self):
        response = self.client.post("/schedules", json={"seed": "evil.test"})
        self.assertEqual(response.status_code, 403)

    def test_run_due_executes_and_marks_last_run(self):
        with self.Session() as session:
            session.add(Schedule(seed="example.test", interval_seconds=60))
            session.commit()

        now = datetime.now(timezone.utc)
        results = run_due(self.Session, self._executor(), now=now)
        self.assertEqual(len(results), 1)
        self.assertIn("subfinder", [tool for tool, _ in self.calls])

        again = run_due(self.Session, self._executor(), now=now)
        self.assertEqual(again, [])


if __name__ == "__main__":
    unittest.main()
