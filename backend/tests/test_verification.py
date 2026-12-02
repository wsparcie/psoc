"""Tests for the verification agent: allow-list, scope and per-step approval."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.verification import ALLOWED_TOOLS
from app.config import Settings
from app.db import Base
from app.findings_store import upsert_finding
from app.main import create_app
from app.models import (
    Asset,
    AssetKind,
    Finding,
    Severity,
    VerificationRun,
    VerificationStep,
)
from app.security import hash_password

PASSWORD = "verification-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


class FakeExecutor:
    def __init__(self):
        self.calls = []

    def __call__(self, tool, target):
        self.calls.append((tool, target))


class VerificationTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

        with self.Session() as session:
            from app.models import Scope, ScopeKind

            session.add(Scope(kind=ScopeKind.allow, value="*.lab.test"))
            in_scope = Asset(
                kind=AssetKind.url, value="https://a.lab.test"
            )
            out_scope = Asset(kind=AssetKind.url, value="https://evil.test")
            session.add_all([in_scope, out_scope])
            session.flush()
            self.good = upsert_finding(
                session,
                fingerprint="1" * 64,
                title="good",
                severity=Severity.high,
                asset=in_scope,
            )[0]
            self.bad = upsert_finding(
                session,
                fingerprint="2" * 64,
                title="bad",
                severity=Severity.high,
                asset=out_scope,
            )[0]
            session.commit()
            self.good_id = self.good.id
            self.bad_id = self.bad.id

        self.executor = FakeExecutor()
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings, db_factory=self.Session, verifier_executor=self.executor
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_only_allowlisted_non_destructive_tools(self):
        self.assertIn("httpx", ALLOWED_TOOLS)
        self.assertNotIn("hydra", ALLOWED_TOOLS)
        self.assertNotIn("sqlmap", ALLOWED_TOOLS)

    def test_propose_scope_checked_steps(self):
        run = self.client.post(f"/findings/{self.good_id}/verification").json()
        self.assertEqual([step["tool"] for step in run["steps"]], ["httpx"])
        self.assertEqual(run["steps"][0]["target"], "https://a.lab.test")
        self.assertFalse(run["steps"][0]["approved"])

    def test_out_of_scope_target_has_no_steps(self):
        run = self.client.post(f"/findings/{self.bad_id}/verification").json()
        self.assertEqual(run["steps"], [])

    def test_execution_requires_approval(self):
        run = self.client.post(f"/findings/{self.good_id}/verification").json()
        step_id = run["steps"][0]["id"]

        denied = self.client.post(f"/verification/steps/{step_id}/execute")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.executor.calls, [])

        approved = self.client.post(f"/verification/steps/{step_id}/approve")
        self.assertEqual(approved.status_code, 200)
        executed = self.client.post(f"/verification/steps/{step_id}/execute")
        self.assertEqual(executed.status_code, 200)
        self.assertTrue(executed.json()["executed"])
        self.assertEqual(self.executor.calls, [("httpx", "https://a.lab.test")])

    def test_non_allowlisted_tool_rejected(self):
        with self.Session() as session:
            run = VerificationRun(finding_id=self.good_id)
            session.add(run)
            session.flush()
            step = VerificationStep(
                run_id=run.id, tool="hydra", target="a.lab.test", approved=True
            )
            session.add(step)
            session.commit()
            step_id = step.id

        response = self.client.post(f"/verification/steps/{step_id}/execute")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.executor.calls, [])


if __name__ == "__main__":
    unittest.main()
