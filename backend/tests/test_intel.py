"""Tests for Shodan/Censys/ZoomEye lookups (owned assets, keys from env)."""

import os
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Asset, AssetKind, Scope, ScopeKind
from app.security import hash_password

PASSWORD = "intel-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

SHODAN = {
    "ip_str": "192.0.2.10",
    "ports": [80, 443],
    "hostnames": ["a.lab.test"],
    "data": [{"port": 443, "product": "nginx", "_shodan": {"module": "https"}}],
}


class FakeFetcher:
    def __init__(self, payload):
        self.payload = payload
        self.calls = []

    def __call__(self, url, headers):
        self.calls.append({"url": url, "headers": headers})
        return self.payload


class IntelTest(unittest.TestCase):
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

        self._env = os.environ.get("SHODAN_API_KEY")
        os.environ["SHODAN_API_KEY"] = "test-shodan-key"
        self.fetcher = FakeFetcher(SHODAN)

        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings, db_factory=self.Session, intel_fetcher=self.fetcher
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        if self._env is None:
            os.environ.pop("SHODAN_API_KEY", None)
        else:
            os.environ["SHODAN_API_KEY"] = self._env
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_shodan_lookup_for_owned_asset(self):
        response = self.client.post("/intel/shodan", json={"target": "a.lab.test"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["provider"], "shodan")
        self.assertIn({"port": 443, "service": "nginx"}, body["ports"])
        self.assertEqual(len(self.fetcher.calls), 1)
        self.assertIn("key=test-shodan-key", self.fetcher.calls[0]["url"])

        with self.Session() as session:
            services = session.execute(
                select(Asset).where(Asset.kind == AssetKind.service)
            ).scalars().all()
        values = {asset.value for asset in services}
        self.assertIn("a.lab.test:443", values)

    def test_out_of_scope_target_refused(self):
        response = self.client.post("/intel/shodan", json={"target": "evil.test"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.fetcher.calls, [])

    def test_missing_key_returns_503(self):
        os.environ.pop("SHODAN_API_KEY", None)
        response = self.client.post("/intel/shodan", json={"target": "a.lab.test"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.fetcher.calls, [])

    def test_unknown_provider_404(self):
        response = self.client.post("/intel/nope", json={"target": "a.lab.test"})
        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
