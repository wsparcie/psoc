"""Tests for binary analysis imports and the Ghidra argv builder."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.lab.binary import ghidra_argv
from app.main import create_app
from app.models import Finding
from app.security import hash_password

PASSWORD = "binary-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

CAPA = {
    "rules": {
        "create process": {
            "meta": {
                "namespace": "host-interaction/process/create",
                "severity": "high",
                "attack": [{"id": "T1106", "technique": "Native API"}],
                "description": "Creates a process",
            }
        },
        "encode data": {"meta": {"namespace": "data-manipulation/encoding", "severity": "low"}},
    }
}

YARA = [
    {
        "rule": "MalwareX",
        "tags": ["malware"],
        "meta": {"file": "sample.bin", "description": "Known family"},
    },
    {"rule": "SuspiciousString", "tags": [], "meta": {"severity": "medium"}},
]


class BinaryTest(unittest.TestCase):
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

    def test_ghidra_argv_is_a_list_without_shell(self):
        argv = ghidra_argv("/projects", "/samples/a.bin")
        self.assertIsInstance(argv, list)
        self.assertEqual(argv[0], "/opt/ghidra/support/analyzeHeadless")
        self.assertIn("/samples/a.bin", argv)
        self.assertIn("-postScript", argv)

    def test_capa_import(self):
        response = self.client.post("/binary/import/capa", json={"report": CAPA})
        self.assertEqual(response.json()["imported"], 2)
        by_title = {f.title: f for f in self._findings()}
        self.assertEqual(by_title["create process"].severity.value, "high")
        self.assertEqual(by_title["create process"].reproduction, "T1106")
        self.assertEqual(by_title["encode data"].severity.value, "low")

    def test_yara_import(self):
        response = self.client.post("/binary/import/yara", json={"matches": YARA})
        self.assertEqual(response.json()["imported"], 2)
        by_title = {f.title: f for f in self._findings()}
        self.assertEqual(by_title["MalwareX"].severity.value, "high")
        self.assertEqual(by_title["SuspiciousString"].severity.value, "medium")

    def test_import_is_idempotent(self):
        self.client.post("/binary/import/capa", json={"report": CAPA})
        self.client.post("/binary/import/capa", json={"report": CAPA})
        self.assertEqual(len(self._findings()), 2)


if __name__ == "__main__":
    unittest.main()
