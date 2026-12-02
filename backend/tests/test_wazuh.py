"""Tests for Wazuh alert parsing and ingestion."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Alert
from app.security import hash_password
from app.soc.wazuh import parse_wazuh

PASSWORD = "wazuh-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

WAZUH_ALERT = {
    "id": "1600000000.123456",
    "timestamp": "2026-01-02T03:04:05.000Z",
    "rule": {
        "id": "5710",
        "level": 10,
        "description": "sshd: brute force attempt",
        "mitre": {"id": ["T1110"]},
    },
    "agent": {"name": "web01", "ip": "10.0.0.5"},
    "data": {"srcip": "198.51.100.9"},
}


class WazuhTest(unittest.TestCase):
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
        self.app = create_app(settings, db_factory=self.Session)
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _alerts(self):
        with self.Session() as session:
            return session.execute(select(Alert)).scalars().all()

    def test_parse_wazuh_maps_fields_and_severity(self):
        record = parse_wazuh(WAZUH_ALERT)
        self.assertEqual(record["source"], "wazuh")
        self.assertEqual(record["external_id"], "1600000000.123456")
        self.assertEqual(record["rule_id"], "5710")
        self.assertEqual(record["severity"].value, "high")
        self.assertEqual(record["host"], "web01")
        self.assertEqual(record["source_ip"], "198.51.100.9")
        self.assertEqual(record["mitre"], ["T1110"])
        self.assertIsNotNone(record["event_time"])

    def test_ingest_deduplicates_by_external_id(self):
        response = self.client.post("/alerts/ingest/wazuh", json={"alerts": [WAZUH_ALERT]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"ingested": 1})

        self.client.post("/alerts/ingest/wazuh", json={"alerts": [WAZUH_ALERT]})
        self.assertEqual(len(self._alerts()), 1)

    def test_list_alerts_filters(self):
        self.client.post("/alerts/ingest/wazuh", json={"alerts": [WAZUH_ALERT]})
        all_alerts = self.client.get("/alerts").json()
        self.assertEqual(len(all_alerts), 1)
        self.assertEqual(all_alerts[0]["mitre"], ["T1110"])

        filtered = self.client.get("/alerts", params={"severity": "high"}).json()
        self.assertEqual(len(filtered), 1)
        none = self.client.get("/alerts", params={"severity": "critical"}).json()
        self.assertEqual(none, [])


if __name__ == "__main__":
    unittest.main()
