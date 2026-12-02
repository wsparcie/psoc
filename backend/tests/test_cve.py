"""Tests for CVE parsing, merging and the read API."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.cve.sync import parse_nvd, sync
from app.db import Base
from app.main import create_app
from app.models import Cve
from app.security import hash_password

PASSWORD = "cve-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

NVD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2020-1111",
                "descriptions": [{"lang": "en", "value": "Example flaw"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                    ]
                },
                "published": "2020-01-01T00:00:00.000",
                "lastModified": "2020-02-01T00:00:00.000",
            }
        }
    ]
}
KEV = {"vulnerabilities": [{"cveID": "CVE-2020-2222", "dueDate": "2021-11-03"}]}
EPSS = "cve,epss,percentile\nCVE-2020-1111,0.42,0.90\nCVE-2020-2222,0.97,0.99\n"


class CveTest(unittest.TestCase):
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

    def _sync(self):
        with self.Session() as session:
            return sync(
                session, nvd_payload=NVD, kev_payload=KEV, epss_text=EPSS
            )

    def _rows(self):
        with self.Session() as session:
            return {
                row.cve_id: row
                for row in session.execute(select(Cve)).scalars()
            }

    def test_parse_nvd(self):
        rows = parse_nvd(NVD)
        self.assertEqual(rows[0]["cve_id"], "CVE-2020-1111")
        self.assertEqual(rows[0]["cvss_score"], 9.8)
        self.assertEqual(rows[0]["severity"], "CRITICAL")
        self.assertEqual(rows[0]["description"], "Example flaw")

    def test_sync_merges_all_sources(self):
        counts = self._sync()
        self.assertEqual(counts, {"total": 2, "nvd": 1, "kev": 1, "epss": 2})

        rows = self._rows()
        self.assertEqual(set(rows), {"CVE-2020-1111", "CVE-2020-2222"})

        nvd_row = rows["CVE-2020-1111"]
        self.assertEqual(nvd_row.severity.value, "critical")
        self.assertEqual(nvd_row.cvss_score, 9.8)
        self.assertFalse(nvd_row.kev)
        self.assertAlmostEqual(nvd_row.epss, 0.42)
        self.assertEqual(nvd_row.description, "Example flaw")

        kev_row = rows["CVE-2020-2222"]
        self.assertTrue(kev_row.kev)
        self.assertEqual(kev_row.kev_due_date, "2021-11-03")
        self.assertAlmostEqual(kev_row.epss, 0.97)
        self.assertIsNone(kev_row.description)

    def test_sync_is_idempotent(self):
        self._sync()
        self._sync()
        self.assertEqual(len(self._rows()), 2)

    def test_api_list_and_filter(self):
        self._sync()
        kev_only = self.client.get("/cves", params={"kev": "true"})
        self.assertEqual([row["cve_id"] for row in kev_only.json()], ["CVE-2020-2222"])

        detail = self.client.get("/cves/CVE-2020-1111")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["severity"], "critical")
        self.assertEqual(self.client.get("/cves/CVE-9999-9999").status_code, 404)


if __name__ == "__main__":
    unittest.main()
