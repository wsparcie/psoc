"""Tests for saved views (per-page filter presets)."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.security import hash_password

PASSWORD = "views-admin-password"
PASSWORD_HASH = hash_password(PASSWORD)


class SavedViewTest(unittest.TestCase):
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

    def _create(self, name="TLS high", page="findings", params=None):
        return self.admin.post(
            "/views",
            json={
                "name": name,
                "page": page,
                "params": params or {"severity": "high"},
            },
        )

    def test_create_list_delete(self):
        created = self._create()
        self.assertEqual(created.status_code, 201, created.text)
        view = created.json()
        self.assertEqual(view["page"], "findings")
        self.assertEqual(view["created_by"], "admin")

        listed = self.admin.get("/views", params={"page": "findings"})
        self.assertEqual(listed.status_code, 200)
        self.assertEqual([row["name"] for row in listed.json()], ["TLS high"])

        deleted = self.admin.delete(f"/views/{view['id']}")
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.admin.get("/views").json(), [])

    def test_duplicate_and_invalid(self):
        self._create()
        self.assertEqual(self._create().status_code, 409)
        self.assertEqual(self._create(name="A", page="nope").status_code, 422)
        self.assertEqual(self._create(name="", page="findings").status_code, 422)

    def test_viewer_can_list_but_not_create(self):
        user = self.admin.post(
            "/users",
            json={"username": "viewer1", "password": "password123", "role": "viewer"},
        )
        self.assertEqual(user.status_code, 201)
        viewer = TestClient(self.app)
        viewer.post(
            "/auth/login", json={"username": "viewer1", "password": "password123"}
        )
        self.assertEqual(viewer.get("/views").status_code, 200)
        self.assertEqual(self._create(name="nope").status_code, 201)
        refused = viewer.post(
            "/views", json={"name": "x", "page": "findings", "params": {}}
        )
        self.assertEqual(refused.status_code, 403)


if __name__ == "__main__":
    unittest.main()
