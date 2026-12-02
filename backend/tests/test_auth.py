"""Tests for the single-admin authentication guard."""

import unittest

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.security import hash_password

PASSWORD = "correct horse battery staple"
PASSWORD_HASH = hash_password(PASSWORD)


def make_client(**overrides) -> TestClient:
    settings = Settings(
        admin_username="admin",
        admin_password_hash=PASSWORD_HASH,
        session_secret="test-secret-" * 4,
        login_max_attempts=overrides.get("login_max_attempts", 5),
        login_window_seconds=overrides.get("login_window_seconds", 300),
    )
    return TestClient(create_app(settings))


class AuthTest(unittest.TestCase):
    def test_health_is_public(self):
        response = make_client().get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_login_sets_session_cookie(self):
        client = make_client()
        response = client.post(
            "/auth/login", json={"username": "admin", "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"username": "admin"})
        self.assertIn("soc_session", response.cookies)

        me = client.get("/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "admin")

    def test_protected_routes_require_a_session(self):
        client = make_client()
        cases = [
            ("get", "/auth/me"),
            ("post", "/auth/logout"),
            ("get", "/scope"),
            ("get", "/does-not-exist"),
        ]
        for method, path in cases:
            with self.subTest(path=path):
                response = getattr(client, method)(path)
                self.assertEqual(response.status_code, 401)

    def test_wrong_password_rejected_then_rate_limited(self):
        client = make_client(login_max_attempts=3)
        for _ in range(3):
            response = client.post(
                "/auth/login", json={"username": "admin", "password": "wrong"}
            )
            self.assertEqual(response.status_code, 401)

        blocked = client.post(
            "/auth/login", json={"username": "admin", "password": "wrong"}
        )
        self.assertEqual(blocked.status_code, 429)

        still_blocked = client.post(
            "/auth/login", json={"username": "admin", "password": PASSWORD}
        )
        self.assertEqual(still_blocked.status_code, 429)

    def test_successful_login_resets_limiter(self):
        client = make_client(login_max_attempts=3)
        for _ in range(2):
            client.post("/auth/login", json={"username": "admin", "password": "wrong"})

        ok = client.post("/auth/login", json={"username": "admin", "password": PASSWORD})
        self.assertEqual(ok.status_code, 200)

        for _ in range(2):
            again = client.post(
                "/auth/login", json={"username": "admin", "password": "wrong"}
            )
            self.assertEqual(again.status_code, 401)

    def test_logout_clears_session(self):
        client = make_client()
        client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

        response = client.post("/auth/logout")
        self.assertEqual(response.status_code, 204)

        me = client.get("/auth/me")
        self.assertEqual(me.status_code, 401)

    def test_unknown_username_rejected(self):
        response = make_client().post(
            "/auth/login", json={"username": "root", "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 401)

    def test_strict_security_headers(self):
        response = make_client().get("/health")
        csp = response.headers.get("content-security-policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")

    def test_missing_admin_hash_fails_closed(self):
        settings = Settings(
            admin_username="admin",
            admin_password_hash="",
            session_secret="test-secret-" * 4,
        )
        client = TestClient(create_app(settings))
        response = client.post("/auth/login", json={"username": "admin", "password": ""})
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
