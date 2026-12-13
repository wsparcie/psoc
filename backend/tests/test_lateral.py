"""Tests for lateral movement detector."""

import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import Alert, Severity
from app.soc.lateral import detect_lateral


class LateralTest(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(engine)
        self.session = sessionmaker(bind=engine, expire_on_commit=False)()

    def tearDown(self):
        self.session.close()

    def _alert(self, src, dest, offset_minutes=0):
        t = datetime.now(timezone.utc) - timedelta(minutes=offset_minutes)
        a = Alert(
            source="suricata",
            external_id=f"lat-{src}-{dest}-{offset_minutes}",
            title="Test",
            severity=Severity.medium,
            source_ip=src,
            dest_ip=dest,
            event_time=t,
        )
        self.session.add(a)
        self.session.flush()
        return a

    def test_lateral_detected(self):
        src = "198.51.100.9"
        for i in range(5):
            self._alert(src, f"10.0.0.{i + 1}", offset_minutes=i)
        self.session.commit()

        results = detect_lateral(self.session, min_hosts=3, window_minutes=60)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], src)
        self.assertEqual(results[0]["host_count"], 5)
        self.assertIn("T1021", results[0]["mitre_techniques"])

    def test_below_threshold(self):
        src = "198.51.100.9"
        self._alert(src, "10.0.0.1")
        self._alert(src, "10.0.0.2")
        self.session.commit()

        results = detect_lateral(self.session, min_hosts=3, window_minutes=60)
        self.assertEqual(len(results), 0)

    def test_external_dest_ignored(self):
        src = "198.51.100.9"
        for i in range(5):
            # External destinations should be ignored
            self._alert(src, f"8.8.{i}.1")
        self.session.commit()

        results = detect_lateral(self.session, min_hosts=3, window_minutes=60)
        self.assertEqual(len(results), 0)
