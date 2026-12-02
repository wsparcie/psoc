"""Tests for the scope CRUD/check API and its audit trail."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import AuditLog
from app.security import hash_password

PASSWORD = "scope-test-password"
PASSWORD_HASH = hash_password(PASSWORD)


class ScopeApiTest(unittest.TestCase):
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

    def _audit(self):
        with self.Session() as session:
            return session.query(AuditLog).order_by(AuditLog.id).all()

    def _create(self, kind, value):
        return self.client.post("/scope", json={"kind": kind, "value": value})

    def test_requires_session(self):
        anonymous = TestClient(self.app)
        self.assertEqual(anonymous.get("/scope").status_code, 401)

    def test_crud_roundtrip(self):
        created = self._create("allow", "example.test")
        self.assertEqual(created.status_code, 201)
        entry_id = created.json()["id"]

        listed = self.client.get("/scope")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual([e["value"] for e in listed.json()], ["example.test"])

        updated = self.client.put(f"/scope/{entry_id}", json={"value": "*.example.test"})
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["value"], "*.example.test")

        deleted = self.client.delete(f"/scope/{entry_id}")
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get("/scope").json(), [])

    def test_invalid_value_rejected(self):
        response = self._create("allow", "not a host")
        self.assertEqual(response.status_code, 422)

    def test_duplicate_entry_conflicts(self):
        self.assertEqual(self._create("allow", "example.test").status_code, 201)
        self.assertEqual(self._create("allow", "example.test").status_code, 409)

    def test_check_inside_scope(self):
        self._create("allow", "example.test")
        response = self.client.post("/scope/check", json={"target": "https://example.test/x"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["host"], "example.test")

    def test_check_outside_scope_403_and_audited(self):
        self._create("allow", "example.test")
        response = self.client.post("/scope/check", json={"target": "evil.test"})
        self.assertEqual(response.status_code, 403)

        actions = [entry.action for entry in self._audit()]
        self.assertIn("scope.check.denied", actions)

    def test_exclusions_win(self):
        self._create("allow", "*.lab.test")
        self._create("deny", "prod.lab.test")

        denied = self.client.post("/scope/check", json={"target": "prod.lab.test"})
        self.assertEqual(denied.status_code, 403)

        allowed = self.client.post("/scope/check", json={"target": "a.lab.test"})
        self.assertEqual(allowed.status_code, 200)

    def test_empty_scope_denies(self):
        response = self.client.post("/scope/check", json={"target": "example.test"})
        self.assertEqual(response.status_code, 403)

    def test_mutations_are_audited(self):
        entry_id = self._create("allow", "example.test").json()["id"]
        self.client.put(f"/scope/{entry_id}", json={"value": "*.example.test"})
        self.client.delete(f"/scope/{entry_id}")

        actions = [entry.action for entry in self._audit()]
        self.assertEqual(
            actions, ["scope.create", "scope.update", "scope.delete"]
        )


if __name__ == "__main__":
    unittest.main()
