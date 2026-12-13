"""Tests for kill-chain reconstruction."""

import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import Alert, Severity
from app.soc.killchain import build_chains, _tactic_for, _tactic_index


class TacticMappingTest(unittest.TestCase):
    def test_known_technique(self):
        self.assertEqual(_tactic_for(["T1046"]), "discovery")

    def test_lateral_movement(self):
        self.assertEqual(_tactic_for(["T1021"]), "lateral-movement")

    def test_unknown_technique(self):
        self.assertIsNone(_tactic_for(["T9999"]))

    def test_tactic_ordering(self):
        self.assertLess(
            _tactic_index("reconnaissance"),
            _tactic_index("lateral-movement"),
        )
        self.assertLess(
            _tactic_index("lateral-movement"),
            _tactic_index("exfiltration"),
        )


class KillChainTest(unittest.TestCase):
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

    def _alert(self, src, dest, mitre, severity=Severity.medium, offset_min=0):
        t = datetime.now(timezone.utc) - timedelta(minutes=offset_min)
        a = Alert(
            source="suricata",
            external_id=f"test-{src}-{dest}-{offset_min}",
            title="Test alert",
            severity=severity,
            source_ip=src,
            dest_ip=dest,
            mitre=mitre,
            event_time=t,
        )
        self.session.add(a)
        self.session.flush()
        return a

    def test_single_source_chain(self):
        self._alert("198.51.100.9", "10.0.0.1", ["T1046"], offset_min=5)
        self._alert("198.51.100.9", "10.0.0.2", ["T1021"], offset_min=3)
        self._alert("198.51.100.9", "10.0.0.3", ["T1041"], offset_min=1)
        self.session.commit()

        chains = build_chains(self.session, window_hours=1, min_events=2)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain["source_ip"], "198.51.100.9")
        self.assertEqual(chain["event_count"], 3)
        self.assertEqual(chain["highest_tactic"], "exfiltration")
        self.assertIn("lateral-movement", chain["tactics"])

    def test_min_events_filter(self):
        self._alert("198.51.100.1", "10.0.0.1", ["T1046"])
        self.session.commit()
        chains = build_chains(self.session, window_hours=1, min_events=2)
        self.assertEqual(len(chains), 0)

    def test_threat_score_ordering(self):
        # High-severity attacker should rank above low-severity
        self._alert("1.2.3.4", "10.0.0.1", ["T1046"], Severity.critical, 5)
        self._alert("1.2.3.4", "10.0.0.2", ["T1021"], Severity.critical, 3)
        self._alert("5.6.7.8", "10.0.0.1", ["T1046"], Severity.low, 5)
        self._alert("5.6.7.8", "10.0.0.2", ["T1021"], Severity.low, 3)
        self.session.commit()

        chains = build_chains(self.session, window_hours=1, min_events=2)
        self.assertEqual(chains[0]["source_ip"], "1.2.3.4")
