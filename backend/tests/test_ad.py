"""Tests for BloodHound/PingCastle import."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Finding
from app.security import hash_password

PASSWORD = "ad-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

NODES = [
    {
        "Properties": {
            "name": "svc_sql@LAB.TEST",
            "admincount": True,
            "hasspn": True,
        }
    },
    {"Properties": {"name": "old_user@LAB.TEST", "enabled": False}},
    {"Properties": {"name": "nobody@LAB.TEST"}},
]

RULES = [
    {"name": "Stale admin accounts", "severity": 85},
    {"name": "Minor finding", "severity": "low"},
]


class AdTest(unittest.TestCase):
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

    def _findings(self):
        with self.Session() as session:
            return session.execute(select(Finding)).scalars().all()

    def test_bloodhound_import_creates_findings(self):
        response = self.client.post("/ad/import/bloodhound", json={"nodes": NODES})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["imported"], 3)
        titles = {finding.title for finding in self._findings()}
        self.assertIn("AD: privileged account (adminCount)", titles)
        self.assertIn("AD: Kerberoastable account (SPN)", titles)
        self.assertIn("AD: disabled account still present", titles)

    def test_pingcastle_import_maps_severity(self):
        response = self.client.post("/ad/import/pingcastle", json={"rules": RULES})
        self.assertEqual(response.json()["imported"], 2)
        by_title = {f.title: f for f in self._findings()}
        self.assertEqual(by_title["Stale admin accounts"].severity.value, "critical")
        self.assertEqual(by_title["Minor finding"].severity.value, "low")

    def test_import_is_idempotent(self):
        self.client.post("/ad/import/bloodhound", json={"nodes": NODES})
        self.client.post("/ad/import/bloodhound", json={"nodes": NODES})
        self.assertEqual(len(self._findings()), 3)


if __name__ == "__main__":
    unittest.main()
