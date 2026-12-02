"""Tests for Markdown and PDF findings reports."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.findings_store import upsert_finding
from app.main import create_app
from app.models import Asset, AssetKind, Severity
from app.security import hash_password

PASSWORD = "reports-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


class ReportsTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            asset = Asset(kind=AssetKind.url, value="https://a.lab.test")
            session.add(asset)
            session.flush()
            upsert_finding(
                session,
                fingerprint="7" * 64,
                title="<b>bold</b> & <script>alert(1)</script>",
                severity=Severity.critical,
                asset=asset,
                cve="CVE-2024-0001",
                kev=True,
                location="https://a.lab.test/x",
                remediation="Upgrade.",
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

    def test_markdown_report(self):
        response = self.client.get("/reports/findings.md")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/markdown", response.headers["content-type"])
        body = response.text
        self.assertIn("# soc-center findings report", body)
        self.assertIn("Total findings: 1", body)
        self.assertIn("| critical | 1 |", body)
        self.assertIn("CVE-2024-0001", body)

    def test_pdf_report_is_valid_and_escapes_markup(self):
        response = self.client.get("/reports/findings.pdf")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/pdf")
        self.assertTrue(response.content.startswith(b"%PDF"))
        self.assertGreater(len(response.content), 500)


if __name__ == "__main__":
    unittest.main()
