"""Tests for the approved, encrypted password audit."""

import json
import os
import unittest

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import PasswordAudit, Scope, ScopeKind
from app.security import hash_password

PASSWORD = "audit-test-password"
PASSWORD_HASH = hash_password(PASSWORD)
PLAINTEXT = "Secret" + "123"


class FakeCracker:
    def __init__(self):
        self.calls = []

    def __call__(self, hashes):
        self.calls.append(list(hashes))
        return [{"hash": "h1", "plaintext": PLAINTEXT}]


class PasswordAuditTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="*.lab.test"))
            session.commit()

        self._env = os.environ.get("AUDIT_ENCRYPTION_KEY")
        self.key = Fernet.generate_key().decode()
        os.environ["AUDIT_ENCRYPTION_KEY"] = self.key

        self.cracker = FakeCracker()
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings, db_factory=self.Session, password_cracker=self.cracker
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        if self._env is None:
            os.environ.pop("AUDIT_ENCRYPTION_KEY", None)
        else:
            os.environ["AUDIT_ENCRYPTION_KEY"] = self._env
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _audits(self):
        with self.Session() as session:
            return session.execute(select(PasswordAudit)).scalars().all()

    def test_requires_approval(self):
        response = self.client.post(
            "/password-audit",
            json={"target": "a.lab.test", "hashes": ["h1"], "approved": False},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.cracker.calls, [])

    def test_out_of_scope_refused(self):
        response = self.client.post(
            "/password-audit",
            json={"target": "evil.test", "hashes": ["h1"], "approved": True},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.cracker.calls, [])

    def test_results_encrypted_and_no_plaintext_echoed(self):
        response = self.client.post(
            "/password-audit",
            json={"target": "a.lab.test", "hashes": ["h1"], "approved": True},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["cracked"], 1)
        self.assertNotIn(PLAINTEXT, response.text)
        self.assertEqual(self.cracker.calls, [["h1"]])

        audits = self._audits()
        self.assertEqual(len(audits), 1)
        self.assertNotIn(PLAINTEXT, audits[0].encrypted_results)
        decrypted = json.loads(
            Fernet(self.key.encode()).decrypt(
                audits[0].encrypted_results.encode()
            )
        )
        self.assertEqual(decrypted[0]["plaintext"], PLAINTEXT)

    def test_missing_key_returns_503(self):
        os.environ.pop("AUDIT_ENCRYPTION_KEY", None)
        response = self.client.post(
            "/password-audit",
            json={"target": "a.lab.test", "hashes": ["h1"], "approved": True},
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.cracker.calls, [])


if __name__ == "__main__":
    unittest.main()
