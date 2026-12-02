"""Tests for alert<->asset correlation and per-host risk score."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.findings_store import upsert_finding
from app.main import create_app
from app.models import Alert, Asset, AssetKind, Severity
from app.security import hash_password

PASSWORD = "risk-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


def wazuh_alert(external_id, level, host="web01"):
    return {
        "id": external_id,
        "timestamp": "2026-03-01T00:00:00.000Z",
        "rule": {"id": "100", "level": level, "description": "test alert"},
        "agent": {"name": host},
    }


class RiskTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add(Asset(kind=AssetKind.host, value="web01"))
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

    def _ingest(self, *alerts):
        self.client.post("/alerts/ingest/wazuh", json={"alerts": list(alerts)})

    def test_alert_is_correlated_to_asset(self):
        self._ingest(wazuh_alert("1", 10))
        with self.Session() as session:
            alert = session.execute(select(Alert)).scalar_one()
            self.assertIsNotNone(alert.asset_id)

    def test_risk_combines_alerts_and_findings(self):
        self._ingest(wazuh_alert("1", 10))  # high -> weight 5
        with self.Session() as session:
            asset = session.execute(select(Asset)).scalar_one()
            upsert_finding(
                session,
                fingerprint="f" * 64,
                title="finding",
                severity=Severity.high,  # weight 5
                asset=asset,
            )
            session.commit()

        risk = self.client.get("/risk").json()
        self.assertEqual(len(risk), 1)
        self.assertEqual(risk[0]["host"], "web01")
        self.assertEqual(risk[0]["score"], 10)
        self.assertEqual(risk[0]["level"], "medium")
        self.assertEqual(risk[0]["alerts"], 1)
        self.assertEqual(risk[0]["findings"], 1)

    def test_more_severe_alerts_raise_the_level(self):
        self._ingest(wazuh_alert("1", 14))  # critical -> weight 10
        self._ingest(wazuh_alert("2", 14))  # critical -> weight 10
        risk = self.client.get("/risk").json()
        self.assertEqual(risk[0]["score"], 20)
        self.assertEqual(risk[0]["level"], "high")


if __name__ == "__main__":
    unittest.main()
