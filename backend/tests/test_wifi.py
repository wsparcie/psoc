"""Tests for Wi-Fi observation import (owned SSIDs only)."""

import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Scope, ScopeKind, WifiObservation
from app.security import hash_password

PASSWORD = "wifi-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

NETWORKS = [
    {
        "ssid": "CorpWiFi",
        "bssid": "00:11:22:33:44:55",
        "encryption": "WPA2",
        "channel": 6,
        "signal": -55,
        "hidden": False,
    },
    {
        "ssid": "GuestWiFi",
        "bssid": "66:77:88:99:aa:bb",
        "encryption": "open",
        "channel": 11,
    },
]


class WifiTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="CorpWiFi"))
            session.commit()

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

    def test_only_owned_ssids_imported(self):
        response = self.client.post("/wifi/import", json={"networks": NETWORKS})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"imported": 1, "skipped": 1})

        with self.Session() as session:
            rows = session.execute(select(WifiObservation)).scalars().all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].ssid, "CorpWiFi")
        self.assertEqual(rows[0].encryption, "WPA2")
        self.assertEqual(rows[0].channel, 6)

    def test_all_out_of_scope(self):
        response = self.client.post(
            "/wifi/import", json={"networks": [NETWORKS[1]]}
        )
        self.assertEqual(response.json(), {"imported": 0, "skipped": 1})


if __name__ == "__main__":
    unittest.main()
