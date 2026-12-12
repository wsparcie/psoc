"""Tests for cross-origin refusal, request rate limiting and cookie flags."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.security import hash_password

PASSWORD = "hardening-password"
PASSWORD_HASH = hash_password(PASSWORD)


def _settings(**overrides) -> Settings:
    values = dict(
        admin_username="admin",
        admin_password_hash=PASSWORD_HASH,
        session_secret="test-secret-" * 4,
    )
    values.update(overrides)
    return Settings(**values)


class HardeningTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _client(self, **overrides) -> TestClient:
        app = create_app(
            _settings(**overrides), db_factory=self.Session, remediation_vcs=None
        )
        client = TestClient(app)
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        return client

    def test_cross_origin_post_refused(self):
        client = self._client()
        response = client.post(
            "/scope",
            json={"kind": "allow", "value": "x.lab.test"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertIn("cross-origin", response.json()["detail"])

    def test_same_origin_post_allowed(self):
        client = self._client()
        response = client.post(
            "/scope",
            json={"kind": "allow", "value": "x.lab.test"},
            headers={"Origin": "http://testserver"},
        )
        self.assertEqual(response.status_code, 201)

    def test_request_rate_limit(self):
        app = create_app(
            _settings(rate_limit_per_minute=2),
            db_factory=self.Session,
            remediation_vcs=None,
        )
        client = TestClient(app)
        self.assertEqual(
            client.post(
                "/auth/login", json={"username": "admin", "password": PASSWORD}
            ).status_code,
            200,
        )
        self.assertEqual(client.get("/auth/me").status_code, 200)
        self.assertEqual(client.get("/auth/me").status_code, 429)

    def test_secure_cookie_flag(self):
        app = create_app(
            _settings(session_https_only=True),
            db_factory=self.Session,
            remediation_vcs=None,
        )
        client = TestClient(app)
        response = client.post(
            "/auth/login", json={"username": "admin", "password": PASSWORD}
        )
        cookie = response.headers.get("set-cookie", "").lower()
        self.assertIn("soc_session", cookie)
        self.assertIn("secure", cookie)


if __name__ == "__main__":
    unittest.main()
