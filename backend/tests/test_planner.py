"""Tests for the bounded planning loop and its API."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.planner import Proposal
from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Scope, ScopeKind
from app.security import hash_password

PASSWORD = "planner-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


class FakePlanner:
    def __init__(self):
        self.calls = []

    def propose(self, run, history):
        self.calls.append(len(history))
        sequence = ["dnsx", "httpx", "nuclei"]
        if len(history) >= len(sequence):
            return None
        return Proposal(tool=sequence[len(history)], target=run.target, rationale="test")


class FakeExecutor:
    def __init__(self):
        self.calls = []

    def __call__(self, tool, target):
        self.calls.append((tool, target))
        return f"ran {tool} on {target}"


class PlannerTest(unittest.TestCase):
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

        self.planner = FakePlanner()
        self.executor = FakeExecutor()
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings,
            db_factory=self.Session,
            planner=self.planner,
            planner_executor=self.executor,
            remediation_vcs=None,
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _start(self, target="a.lab.test", max_steps=2):
        return self.client.post(
            "/plans", json={"target": target, "goal": "assess", "max_steps": max_steps}
        )

    def test_start_proposes_one_unapproved_step(self):
        response = self._start()
        self.assertEqual(response.status_code, 201)
        body = response.json()
        self.assertEqual(body["status"], "awaiting_approval")
        self.assertEqual(len(body["steps"]), 1)
        self.assertEqual(body["steps"][0]["tool"], "dnsx")
        self.assertFalse(body["steps"][0]["approved"])

    def test_out_of_scope_refused(self):
        response = self._start(target="evil.example")
        self.assertEqual(response.status_code, 403)

    def test_advance_requires_approval(self):
        run = self._start().json()
        response = self.client.post(f"/plans/{run['id']}/advance")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.executor.calls, [])

    def test_full_loop_runs_approved_steps_then_completes(self):
        run = self._start(max_steps=2).json()
        step1 = run["steps"][0]["id"]

        approved = self.client.post(
            f"/plans/{run['id']}/steps/{step1}/approve"
        )
        self.assertEqual(approved.status_code, 200)
        self.assertTrue(approved.json()["steps"][0]["approved"])

        advanced = self.client.post(f"/plans/{run['id']}/advance")
        self.assertEqual(advanced.status_code, 200)
        body = advanced.json()
        self.assertEqual(body["status"], "awaiting_approval")
        self.assertTrue(body["steps"][0]["executed"])
        self.assertIn("ran dnsx", body["steps"][0]["observation"])
        self.assertEqual(body["steps"][1]["tool"], "httpx")

        step2 = body["steps"][1]["id"]
        self.client.post(f"/plans/{run['id']}/steps/{step2}/approve")
        done = self.client.post(f"/plans/{run['id']}/advance")
        self.assertEqual(done.status_code, 200)
        self.assertEqual(done.json()["status"], "completed")
        self.assertEqual(
            self.executor.calls,
            [("dnsx", "a.lab.test"), ("httpx", "a.lab.test")],
        )

    def test_stop(self):
        run = self._start().json()
        stopped = self.client.post(f"/plans/{run['id']}/stop")
        self.assertEqual(stopped.status_code, 200)
        self.assertEqual(stopped.json()["status"], "stopped")


if __name__ == "__main__":
    unittest.main()
