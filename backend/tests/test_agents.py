"""Tests for the triage agent and human acceptance of drafts."""

import json
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.findings_store import upsert_finding
from app.llm.client import LLMClient, TokenBudget
from app.main import create_app
from app.models import Finding, Severity
from app.security import hash_password

PASSWORD = "agent-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

DRAFT_JSON = json.dumps(
    {
        "impact": "An attacker could read admin data.",
        "reproduction": "Request /admin without authentication.",
        "remediation": "Enforce authentication on /admin.",
    }
)


def fake_transport(url, headers, payload):
    return {
        "choices": [{"message": {"content": DRAFT_JSON}}],
        "usage": {"total_tokens": 12},
    }


class TriageAgentTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            finding = upsert_finding(
                session,
                fingerprint="a" * 64,
                title="Admin panel exposed",
                severity=Severity.high,
                location="https://a.lab.test/admin",
            )[0]
            session.commit()
            self.finding_id = finding.id

        self.settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.llm = LLMClient(
            base_url="https://gateway.test/v1",
            api_key="test-key",
            models={"triage": "triage-model"},
            budget=TokenBudget(1000),
            transport=fake_transport,
        )

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _client(self, llm=...):
        app = create_app(
            self.settings,
            db_factory=self.Session,
            llm=self.llm if llm is ... else llm,
        )
        client = TestClient(app)
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        return client

    def _finding(self):
        with self.Session() as session:
            return session.execute(select(Finding)).scalar_one()

    def test_triage_creates_draft_without_changing_finding(self):
        client = self._client()
        response = client.post(f"/findings/{self.finding_id}/triage")
        self.assertEqual(response.status_code, 200)
        draft = response.json()
        self.assertEqual(draft["impact"], "An attacker could read admin data.")
        self.assertEqual(draft["model"], "triage-model")
        self.assertFalse(draft["accepted"])

        self.assertIsNone(self._finding().impact)

        drafts = client.get(f"/findings/{self.finding_id}/drafts").json()
        self.assertEqual(len(drafts), 1)

    def test_human_accept_applies_draft(self):
        client = self._client()
        draft = client.post(f"/findings/{self.finding_id}/triage").json()
        accepted = client.post(f"/drafts/{draft['id']}/accept")
        self.assertEqual(accepted.status_code, 200)
        self.assertTrue(accepted.json()["accepted"])

        finding = self._finding()
        self.assertEqual(finding.impact, "An attacker could read admin data.")
        self.assertEqual(finding.remediation, "Enforce authentication on /admin.")

        again = client.post(f"/drafts/{draft['id']}/accept")
        self.assertEqual(again.status_code, 200)

    def test_triage_unavailable_without_llm(self):
        client = self._client(llm=None)
        response = client.post(f"/findings/{self.finding_id}/triage")
        self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
