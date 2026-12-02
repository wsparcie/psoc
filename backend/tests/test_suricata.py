"""Tests for Suricata EVE alert parsing and ingestion."""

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
from app.soc.suricata import parse_suricata

PASSWORD = "suricata-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

EVE = {
    "event_type": "alert",
    "timestamp": "2026-02-03T04:05:06.000Z",
    "flow_id": 12345,
    "community_id": "1:abc123",
    "src_ip": "198.51.100.9",
    "dest_ip": "10.0.0.5",
    "alert": {
        "signature": "ET SCAN Potential SSH Scan",
        "signature_id": 2001219,
        "category": "Attempted Information Leak",
        "severity": 2,
        "metadata": {"mitre_technique_id": ["T1046"]},
    },
}


class SuricataTest(unittest.TestCase):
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

    def test_parse_maps_fields_and_ignores_non_alerts(self):
        self.assertIsNone(parse_suricata({"event_type": "flow"}))
        record = parse_suricata(EVE)
        self.assertEqual(record["source"], "suricata")
        self.assertEqual(record["external_id"], "1:abc123")
        self.assertEqual(record["rule_id"], "2001219")
        self.assertEqual(record["severity"].value, "medium")
        self.assertEqual(record["host"], "10.0.0.5")
        self.assertEqual(record["mitre"], ["T1046"])

    def test_ingest_and_deduplicate(self):
        first = self.client.post("/alerts/ingest/suricata", json={"alerts": [EVE]})
        self.assertEqual(first.json(), {"ingested": 1})
        second = self.client.post("/alerts/ingest/suricata", json={"alerts": [EVE]})
        self.assertEqual(second.json(), {"ingested": 1})
        self.assertEqual(len(self._alerts()), 1)

    def test_list_filters_by_source(self):
        self.client.post("/alerts/ingest/suricata", json={"alerts": [EVE]})
        rows = self.client.get("/alerts", params={"source": "suricata"}).json()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rule_id"], "2001219")


if __name__ == "__main__":
    unittest.main()
