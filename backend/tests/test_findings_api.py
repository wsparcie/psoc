"""Tests for the findings API: dedup, status history, filters and detail."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Asset, Finding
from app.security import hash_password

PASSWORD = "findings-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

BASE_FINDING = {
    "title": "Weak TLS configuration",
    "severity": "high",
    "location": "https://a.lab.test",
    "cve": "CVE-2020-1234",
    "asset": {"kind": "url", "value": "https://a.lab.test"},
}


class FindingsApiTest(unittest.TestCase):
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
        response = self.client.post(
            "/auth/login", json={"username": "admin", "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 200)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _import(self, **overrides):
        payload = {**BASE_FINDING, **overrides}
        return self.client.post("/findings/import", json=payload)

    def _count(self):
        with self.Session() as session:
            return session.query(Finding).count()

    def test_import_creates_finding_and_asset(self):
        response = self._import()
        self.assertEqual(response.status_code, 201)
        body = response.json()
        self.assertEqual(body["status"], "new")
        self.assertEqual(body["severity"], "high")
        self.assertEqual(body["asset"]["value"], "https://a.lab.test")
        self.assertEqual([h["new_status"] for h in body["history"]], ["new"])

        with self.Session() as session:
            self.assertEqual(session.query(Asset).count(), 1)

    def test_import_same_finding_twice_deduplicates(self):
        first = self._import()
        second = self._import()
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(first.json()["id"], second.json()["id"])
        self.assertEqual(self._count(), 1)

    def test_fixed_finding_reopens_when_seen_again(self):
        finding_id = self._import().json()["id"]
        changed = self.client.post(
            f"/findings/{finding_id}/status",
            json={"status": "fixed", "note": "patched"},
        )
        self.assertEqual(changed.status_code, 200)
        self.assertEqual(changed.json()["status"], "fixed")

        again = self._import()
        self.assertEqual(again.json()["status"], "reopened")
        transitions = [(h["old_status"], h["new_status"]) for h in again.json()["history"]]
        self.assertEqual(
            transitions,
            [(None, "new"), ("new", "fixed"), ("fixed", "reopened")],
        )
        self.assertEqual(self._count(), 1)

    def test_status_change_records_history(self):
        finding_id = self._import().json()["id"]
        response = self.client.post(
            f"/findings/{finding_id}/status",
            json={"status": "false_positive", "note": "expected behaviour"},
        )
        self.assertEqual(response.status_code, 200)
        history = response.json()["history"]
        self.assertEqual(history[-1]["new_status"], "false_positive")
        self.assertEqual(history[-1]["note"], "expected behaviour")

    def test_detail_includes_history(self):
        finding_id = self._import().json()["id"]
        self.client.post(f"/findings/{finding_id}/status", json={"status": "confirmed"})
        response = self.client.get(f"/findings/{finding_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["history"]), 2)

    def test_list_filters(self):
        self._import(title="alpha", severity="low", cve=None, kev=False)
        self._import(
            title="beta",
            severity="critical",
            location="https://b.lab.test",
            asset={"kind": "url", "value": "https://b.lab.test"},
            cve="CVE-2024-9999",
            kev=True,
        )

        high = self.client.get("/findings", params={"severity": "critical"})
        self.assertEqual([f["title"] for f in high.json()], ["beta"])

        kev = self.client.get("/findings", params={"kev": "true"})
        self.assertEqual([f["title"] for f in kev.json()], ["beta"])

        search = self.client.get("/findings", params={"q": "alpha"})
        self.assertEqual([f["title"] for f in search.json()], ["alpha"])

        by_cve = self.client.get("/findings", params={"cve": "CVE-2024-9999"})
        self.assertEqual([f["title"] for f in by_cve.json()], ["beta"])

    def test_stats_counts_by_severity_and_status(self):
        self._import(title="first", severity="low")
        self._import(title="second", severity="critical")
        response = self.client.get("/findings/stats")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["total"], 2)
        self.assertEqual(data["by_severity"]["low"], 1)
        self.assertEqual(data["by_severity"]["critical"], 1)
        self.assertEqual(data["by_status"]["new"], 2)

    def test_explicit_fingerprint_is_kept(self):
        response = self._import(fingerprint="deadbeef")
        self.assertEqual(response.json()["fingerprint"], "deadbeef")

    def test_missing_finding_404(self):
        self.assertEqual(self.client.get("/findings/9999").status_code, 404)
        self.assertEqual(
            self.client.post("/findings/9999/status", json={"status": "fixed"}).status_code,
            404,
        )

    def test_requires_session(self):
        anonymous = TestClient(self.app)
        self.assertEqual(anonymous.get("/findings").status_code, 401)


if __name__ == "__main__":
    unittest.main()
