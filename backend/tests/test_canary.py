"""Tests for canary token system."""

import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import Alert
from app.soc.canary import CanaryRegistry


class CanaryTest(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(engine)
        self.session = sessionmaker(bind=engine, expire_on_commit=False)()
        self.registry = CanaryRegistry()

    def tearDown(self):
        self.session.close()

    def test_register_returns_token(self):
        token = self.registry.register(name="admin-creds.txt", kind="file")
        self.assertIn("token_id", token)
        self.assertIn("hash", token)
        self.assertEqual(token["kind"], "file")
        self.assertFalse(token["triggered"])

    def test_trigger_creates_alert(self):
        token = self.registry.register(name="honeypot-ssh", kind="port")
        alert = self.registry.trigger(
            token["token_id"],
            self.session,
            src_ip="198.51.100.9",
        )
        self.assertIsNotNone(alert)
        self.assertEqual(alert.source, "canary")
        self.assertIn("honeypot-ssh", alert.title)
        self.assertEqual(alert.source_ip, "198.51.100.9")
        self.assertEqual(alert.classification, "canary_trigger")

    def test_trigger_unknown_token(self):
        result = self.registry.trigger("nonexistent", self.session)
        self.assertIsNone(result)

    def test_trigger_increments_count(self):
        token = self.registry.register(name="fake-db", kind="url")
        self.registry.trigger(token["token_id"], self.session)
        self.registry.trigger(token["token_id"], self.session)
        tokens = self.registry.list_tokens()
        t = next(t for t in tokens if t["token_id"] == token["token_id"])
        self.assertEqual(t["trigger_count"], 2)
        self.assertTrue(t["triggered"])

    def test_list_tokens(self):
        self.registry.register(name="a", kind="dns")
        self.registry.register(name="b", kind="url")
        self.assertEqual(len(self.registry.list_tokens()), 2)

    def test_alert_has_mitre(self):
        token = self.registry.register(name="canary-dns", kind="dns")
        alert = self.registry.trigger(token["token_id"], self.session)
        self.assertIn("T1083", alert.mitre)
