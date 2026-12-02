"""Tests for MITRE-mapped detection tests and approval gating."""

import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import DetectionRun
from app.security import hash_password

PASSWORD = "detection-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


def wazuh_alert(technique="T1110"):
    return {
        "id": "det-1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "brute force",
            "mitre": {"id": [technique]},
        },
        "agent": {"name": "web01"},
    }


class DetectionTest(unittest.TestCase):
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

    def _create(self, technique="T1110", safe=True):
        response = self.client.post(
            "/detections",
            json={
                "name": "SSH brute force",
                "technique_id": technique,
                "safe": safe,
            },
        )
        self.assertEqual(response.status_code, 201)
        return response.json()["id"]

    def _runs(self):
        with self.Session() as session:
            return session.execute(select(DetectionRun)).scalars().all()

    def test_detected_when_matching_alert_arrived(self):
        test_id = self._create()
        self.client.post("/alerts/ingest/wazuh", json={"alerts": [wazuh_alert()]})

        response = self.client.post(
            f"/detections/{test_id}/run", json={"approved": True}
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["detected"])
        self.assertEqual(body["technique_id"], "T1110")
        self.assertIsNotNone(body["alert_id"])

    def test_requires_approval(self):
        test_id = self._create()
        self.client.post("/alerts/ingest/wazuh", json={"alerts": [wazuh_alert()]})

        response = self.client.post(
            f"/detections/{test_id}/run", json={"approved": False}
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self._runs(), [])

    def test_unsafe_test_cannot_run(self):
        test_id = self._create(safe=False)
        response = self.client.post(
            f"/detections/{test_id}/run", json={"approved": True}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self._runs(), [])

    def test_not_detected_without_matching_technique(self):
        test_id = self._create(technique="T1059")
        self.client.post("/alerts/ingest/wazuh", json={"alerts": [wazuh_alert("T1110")]})
        response = self.client.post(
            f"/detections/{test_id}/run", json={"approved": True}
        )
        self.assertFalse(response.json()["detected"])

    def test_list_reports_last_run(self):
        test_id = self._create()
        self.client.post("/alerts/ingest/wazuh", json={"alerts": [wazuh_alert()]})
        self.client.post(f"/detections/{test_id}/run", json={"approved": True})

        listed = self.client.get("/detections").json()
        self.assertEqual(listed[0]["technique_id"], "T1110")
        self.assertTrue(listed[0]["last_run"]["detected"])


if __name__ == "__main__":
    unittest.main()
