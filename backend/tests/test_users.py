"""Tests for multi-user accounts, roles and the audit viewer."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.security import hash_password

PASSWORD = "rbac-admin-password"
PASSWORD_HASH = hash_password(PASSWORD)


class RoleTest(unittest.TestCase):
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
        self.app = create_app(settings, db_factory=self.Session, remediation_vcs=None)
        self.admin = TestClient(self.app)
        self.admin.post(
            "/auth/login", json={"username": "admin", "password": PASSWORD}
        )

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _create_user(self, username, role, password="password123"):
        response = self.admin.post(
            "/users",
            json={"username": username, "password": password, "role": role},
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def _login(self, username, password="password123"):
        client = TestClient(self.app)
        response = client.post(
            "/auth/login", json={"username": username, "password": password}
        )
        self.assertEqual(response.status_code, 200, response.text)
        return client

    def test_create_and_list_users(self):
        self._create_user("viewer1", "viewer")
        self._create_user("operator1", "operator")
        listing = self.admin.get("/users").json()
        roles = {user["username"]: user["role"] for user in listing}
        self.assertEqual(roles["viewer1"], "viewer")
        self.assertEqual(roles["operator1"], "operator")

    def test_duplicate_and_weak_password_rejected(self):
        self._create_user("dup", "viewer")
        duplicate = self.admin.post(
            "/users", json={"username": "dup", "password": "password123", "role": "viewer"}
        )
        self.assertEqual(duplicate.status_code, 409)
        weak = self.admin.post(
            "/users", json={"username": "weak", "password": "short", "role": "viewer"}
        )
        self.assertEqual(weak.status_code, 422)

    def test_viewer_cannot_mutate_or_admin(self):
        self._create_user("viewer1", "viewer")
        viewer = self._login("viewer1")
        self.assertEqual(viewer.get("/scope").status_code, 200)

        refused = viewer.post(
            "/scope", json={"kind": "allow", "value": "x.lab.test"}
        )
        self.assertEqual(refused.status_code, 403)
        self.assertIn("operator", refused.json()["detail"])

        self.assertEqual(viewer.get("/users").status_code, 403)

    def test_operator_can_mutate_but_not_admin(self):
        self._create_user("operator1", "operator")
        operator = self._login("operator1")
        allowed = operator.post(
            "/scope", json={"kind": "allow", "value": "x.lab.test"}
        )
        self.assertEqual(allowed.status_code, 201)
        self.assertEqual(operator.get("/audit").status_code, 403)

    def test_admin_audit_view_is_paginated(self):
        self._create_user("viewer1", "viewer")
        response = self.admin.get("/audit", params={"limit": 1, "offset": 0})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertGreaterEqual(body["total"], 1)
        self.assertEqual(len(body["items"]), 1)
        self.assertEqual(body["limit"], 1)

    def test_deactivated_user_cannot_log_in(self):
        user = self._create_user("temp", "viewer")
        updated = self.admin.put(f"/users/{user['id']}", json={"active": False})
        self.assertEqual(updated.status_code, 200)
        client = TestClient(self.app)
        response = client.post(
            "/auth/login", json={"username": "temp", "password": "password123"}
        )
        self.assertEqual(response.status_code, 401)

    def test_me_reports_role(self):
        body = self.admin.get("/auth/me").json()
        self.assertEqual(body["role"], "admin")
        self.assertEqual(body["username"], "admin")


if __name__ == "__main__":
    unittest.main()
