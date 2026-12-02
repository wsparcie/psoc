"""Tests for matching CVEs to technologies and prioritisation."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import selectinload, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.cve.match import priority
from app.cve.sync import sync
from app.db import Base
from app.main import create_app
from app.models import Asset, AssetKind, Cve, Finding, Severity
from app.security import hash_password

PASSWORD = "cve-match-password"
PASSWORD_HASH = hash_password(PASSWORD)

NVD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-9999",
                "descriptions": [
                    {"lang": "en", "value": "nginx before 1.21.0 allows request smuggling"}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}
                    ]
                },
                "references": [
                    {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-9999"}
                ],
            }
        }
    ]
}
KEV = {"vulnerabilities": [{"cveID": "CVE-2021-9999", "dueDate": "2022-01-01"}]}
EPSS = "cve,epss,percentile\nCVE-2021-9999,0.95,0.99\n"


class CveMatchTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            sync(session, nvd_payload=NVD, kev_payload=KEV, epss_text=EPSS)
            session.add_all(
                [
                    Asset(
                        kind=AssetKind.url,
                        value="https://a.lab.test",
                        technologies=["nginx 1.20"],
                    ),
                    Asset(
                        kind=AssetKind.url,
                        value="https://b.lab.test",
                        technologies=["apache 2.4"],
                    ),
                ]
            )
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

    def _findings(self):
        with self.Session() as session:
            return (
                session.execute(
                    select(Finding).options(selectinload(Finding.asset))
                )
                .scalars()
                .all()
            )

    def test_kev_is_highest_priority(self):
        with self.Session() as session:
            kev_cve = session.execute(
                select(Cve).where(Cve.cve_id == "CVE-2021-9999")
            ).scalar_one()
            other = Cve(
                cve_id="CVE-2021-0001",
                description="apache issue",
                severity=Severity.high,
                epss=0.5,
                kev=False,
            )
            session.add(other)
            session.flush()

            kev_score, kev_label = priority(kev_cve)
            other_score, other_label = priority(other)
        self.assertEqual(kev_label, "critical")
        self.assertGreater(kev_score, other_score)
        self.assertNotEqual(other_label, "critical")

    def test_match_creates_prioritised_findings(self):
        response = self.client.post("/cves/match")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["matched"], 1)
        self.assertEqual(body["by_priority"]["critical"], 1)

        findings = self._findings()
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.cve, "CVE-2021-9999")
        self.assertTrue(finding.kev)
        self.assertEqual(finding.severity.value, "critical")
        self.assertIn("CVE-2021-9999", finding.reproduction)
        self.assertIn("never executed", finding.remediation)
        self.assertEqual(finding.asset.value, "https://a.lab.test")

    def test_match_is_idempotent(self):
        self.client.post("/cves/match")
        self.client.post("/cves/match")
        self.assertEqual(len(self._findings()), 1)

    def test_unrelated_technology_not_matched(self):
        with self.Session() as session:
            for asset in session.execute(select(Asset)).scalars():
                if asset.value == "https://a.lab.test":
                    session.delete(asset)
            session.commit()
        body = self.client.post("/cves/match").json()
        self.assertEqual(body["matched"], 0)
        self.assertEqual(self._findings(), [])


if __name__ == "__main__":
    unittest.main()
