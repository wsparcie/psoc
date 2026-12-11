"""Tests for the optional high/critical webhook notifier."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Finding, Severity
from app.notify import WebhookNotifier
from app.security import hash_password

PASSWORD = "notify-password"
PASSWORD_HASH = hash_password(PASSWORD)


class FakeNotifier:
    def __init__(self):
        self.calls = []

    def notify_finding(self, finding):
        self.calls.append(finding.title)
        return True


class BrokenNotifier:
    def notify_finding(self, finding):
        raise RuntimeError("webhook down")


class NotifierUnitTest(unittest.TestCase):
    def test_sends_only_high_and_critical(self):
        sent = []
        notifier = WebhookNotifier(
            "https://hook.test/x", transport=lambda url, payload: sent.append(payload)
        )
        high = Finding(
            id=1,
            fingerprint="e" * 64,
            title="High thing",
            severity=Severity.high,
            location="https://a.lab.test",
            reproduction="secret reproduction",
        )
        self.assertTrue(notifier.notify_finding(high))
        self.assertEqual(len(sent), 1)
        self.assertIn("finding", sent[0])
        self.assertNotIn("reproduction", sent[0]["finding"])

        low = Finding(
            id=2, fingerprint="f" * 64, title="Low thing", severity=Severity.low
        )
        self.assertFalse(notifier.notify_finding(low))
        self.assertEqual(len(sent), 1)

    def test_discord_and_slack_payloads(self):
        finding = Finding(
            id=1, fingerprint="a" * 64, title="Discord thing", severity=Severity.high
        )
        captured = []
        WebhookNotifier(
            "https://discord.com/api/webhooks/1/x",
            transport=lambda url, payload: captured.append(payload),
        ).notify_finding(finding)
        self.assertIn("content", captured[0])
        self.assertIn("finding", captured[0])

        captured.clear()
        WebhookNotifier(
            "https://hooks.slack.com/services/x",
            transport=lambda url, payload: captured.append(payload),
        ).notify_finding(finding)
        self.assertIn("text", captured[0])
        self.assertNotIn("finding", captured[0])

    def test_no_url_is_a_noop(self):
        notifier = WebhookNotifier("", transport=lambda url, payload: None)
        finding = Finding(title="x", severity=Severity.critical)
        self.assertFalse(notifier.notify_finding(finding))


class NotifierApiTest(unittest.TestCase):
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

    def _client(self, notifier):
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        app = create_app(
            settings,
            db_factory=self.Session,
            remediation_vcs=None,
            notifier=notifier,
        )
        client = TestClient(app)
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        return client

    def _import(self, client, title, severity):
        return client.post(
            "/findings/import",
            json={
                "title": title,
                "severity": severity,
                "location": "https://a.lab.test",
                "asset": {"kind": "url", "value": "https://a.lab.test"},
            },
        )

    def test_only_new_high_findings_notify(self):
        notifier = FakeNotifier()
        client = self._client(notifier)
        self.assertEqual(self._import(client, "Notify high", "high").status_code, 201)
        self.assertEqual(self._import(client, "Notify low", "low").status_code, 201)
        self.assertEqual(notifier.calls, ["Notify high"])

    def test_webhook_failure_does_not_break_import(self):
        client = self._client(BrokenNotifier())
        response = self._import(client, "Broken hook", "critical")
        self.assertEqual(response.status_code, 201)


if __name__ == "__main__":
    unittest.main()
