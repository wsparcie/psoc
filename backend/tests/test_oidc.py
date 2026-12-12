"""Tests for the OIDC authorization-code flow with a fake provider."""

import base64
import json
import time
import unittest
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api_scan.http import FetchResponse
from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import User


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64json(payload: dict) -> str:
    return _b64(json.dumps(payload, separators=(",", ":")).encode())


class FakeProvider:
    def __init__(self):
        self.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.kid = "test-key"
        self.id_token = None
        self.base = "https://idp.test"
        self.discovery = {
            "issuer": self.base,
            "authorization_endpoint": self.base + "/authorize",
            "token_endpoint": self.base + "/token",
            "jwks_uri": self.base + "/jwks",
        }

    def _jwks(self) -> dict:
        numbers = self.private_key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": self.kid,
                    "alg": "RS256",
                    "n": _b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
                    "e": _b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
                }
            ]
        }

    def sign(self, payload: dict) -> str:
        header = {"alg": "RS256", "kid": self.kid, "typ": "JWT"}
        signing_input = f"{_b64json(header)}.{_b64json(payload)}"
        signature = self.private_key.sign(
            signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return signing_input + "." + _b64(signature)

    def __call__(self, url, method="GET", headers=None, json_body=None, *, form=None):
        if url.endswith("/.well-known/openid-configuration"):
            return FetchResponse(200, {}, json.dumps(self.discovery))
        if url.endswith("/jwks"):
            return FetchResponse(200, {}, json.dumps(self._jwks()))
        if url.endswith("/token"):
            return FetchResponse(
                200, {}, json.dumps({"id_token": self.id_token, "access_token": "x"})
            )
        return FetchResponse(404, {}, "")


def _settings(**overrides) -> Settings:
    values = dict(
        admin_username="admin",
        admin_password_hash="",
        session_secret="test-secret-" * 4,
        oidc_issuer="https://idp.test",
        oidc_client_id="soc-client",
        oidc_client_secret="soc-secret",
        oidc_redirect_uri="http://testserver/auth/oidc/callback",
        oidc_admin_group="soc-admins",
        oidc_operator_group="soc-ops",
    )
    values.update(overrides)
    return Settings(**values)


class OidcTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.provider = FakeProvider()
        self.app = create_app(
            _settings(),
            db_factory=self.Session,
            oidc_transport=self.provider,
            remediation_vcs=None,
        )
        self.client = TestClient(self.app)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _start_login(self):
        response = self.client.get("/auth/oidc/login", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        location = response.headers["location"]
        query = parse_qs(urlsplit(location).query)
        self.assertIn("soc-client", location)
        return query["state"][0], query["nonce"][0]

    def _claims(self, nonce, sub, groups):
        now = int(time.time())
        return {
            "iss": "https://idp.test",
            "aud": "soc-client",
            "sub": sub,
            "preferred_username": "alice",
            "email": "alice@lab.test",
            "iat": now,
            "exp": now + 300,
            "nonce": nonce,
            "groups": groups,
        }

    def _callback(self, state, claims):
        self.provider.id_token = self.provider.sign(claims)
        return self.client.get(
            f"/auth/oidc/callback?code=authcode&state={state}",
            follow_redirects=False,
        )

    def test_admin_group_maps_to_admin_and_creates_user(self):
        state, nonce = self._start_login()
        response = self._callback(state, self._claims(nonce, "sub-admin", ["soc-admins"]))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["location"], "/")

        me = self.client.get("/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "alice")
        self.assertEqual(me.json()["role"], "admin")

        with self.Session() as session:
            user = session.execute(select(User)).scalar_one()
            self.assertEqual(user.provider, "oidc")
            self.assertEqual(user.subject, "sub-admin")
            self.assertEqual(user.role.value, "admin")

    def test_operator_group_and_second_login_reuses_user(self):
        state, nonce = self._start_login()
        self._callback(state, self._claims(nonce, "sub-op", ["soc-ops"]))
        me = self.client.get("/auth/me")
        self.assertEqual(me.json()["role"], "operator")

        # A second login with the same subject reuses the account.
        state2, nonce2 = self._start_login()
        self._callback(state2, self._claims(nonce2, "sub-op", ["soc-ops"]))
        with self.Session() as session:
            users = session.execute(select(User)).scalars().all()
            self.assertEqual(len(users), 1)

    def test_invalid_state_rejected(self):
        self._start_login()
        response = self.client.get(
            "/auth/oidc/callback?code=x&state=wrong", follow_redirects=False
        )
        self.assertEqual(response.status_code, 400)

    def test_unconfigured_returns_503(self):
        app = create_app(
            _settings(oidc_issuer="", oidc_client_id=""),
            db_factory=self.Session,
            remediation_vcs=None,
        )
        client = TestClient(app)
        self.assertEqual(client.get("/auth/oidc/login").status_code, 503)


if __name__ == "__main__":
    unittest.main()
