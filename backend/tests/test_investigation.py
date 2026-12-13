"""Tests for the LLM investigation agent."""

import json
import unittest
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import Alert, Severity
from app.agents.investigation import _parse, investigate_alert
from app.llm.client import LLMClient, LLMResponse, TokenBudget


FAKE_LLM_RESPONSE = {
    "summary": "Samsung Galaxy A71 phone ran Tor Browser DNS leak test via VPN.",
    "device": "Galaxy-A71 (10.0.10.104)",
    "traffic_classification": "benign",
    "evidence": ["DNS query for google.com.onion from VPN tunnel IP", "Device identified via DHCP"],
    "recommended_action": "close",
}


def _fake_transport(url, headers, payload):
    return {
        "choices": [{"message": {"content": json.dumps(FAKE_LLM_RESPONSE)}}],
        "usage": {"total_tokens": 100},
    }


class ParseTest(unittest.TestCase):
    def test_valid_json(self):
        result = _parse(json.dumps(FAKE_LLM_RESPONSE))
        self.assertEqual(result["traffic_classification"], "benign")

    def test_json_embedded_in_text(self):
        text = f"Here is the analysis:\n{json.dumps(FAKE_LLM_RESPONSE)}\nDone."
        result = _parse(text)
        self.assertEqual(result["recommended_action"], "close")

    def test_invalid_falls_back(self):
        result = _parse("not json at all")
        self.assertEqual(result["traffic_classification"], "unknown")


class InvestigationAgentTest(unittest.TestCase):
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

    def _client(self):
        return LLMClient(
            base_url="http://fake/v1",
            api_key="fake",
            models={"investigation": "fake-model"},
            budget=TokenBudget(10_000),
            transport=_fake_transport,
        )

    def test_investigate_alert(self):
        alert = Alert(
            source="suricata",
            external_id="inv-1",
            title="ET DNS Query for .onion domain",
            severity=Severity.high,
            source_ip="10.173.189.16",
            dest_ip="10.173.189.1",
            vlan_id=10,
            device_hostname="Galaxy-A71",
            device_ip="10.0.10.104",
            mac_address="FC:DE:90:A8:81:4F",
            mac_vendor="Samsung",
            subnet_known=False,
            classification="vpn_tunnel_ip",
            enrichment={"checked_ip": "10.173.189.16"},
            event_time=datetime(2026, 2, 3, 11, 57, 29, tzinfo=timezone.utc),
        )
        self.session.add(alert)
        self.session.flush()

        result = investigate_alert(self.session, alert, self._client())
        self.assertEqual(result["traffic_classification"], "benign")
        self.assertEqual(result["recommended_action"], "close")
        self.assertEqual(alert.investigation["traffic_classification"], "benign")

    def test_investigation_stores_model(self):
        alert = Alert(
            source="suricata",
            external_id="inv-2",
            title="Test alert",
            severity=Severity.info,
            source_ip="10.0.10.100",
            enrichment={"checked_ip": "10.0.10.100"},
            event_time=datetime(2026, 2, 3, 12, 0, 0, tzinfo=timezone.utc),
        )
        self.session.add(alert)
        self.session.flush()

        result = investigate_alert(self.session, alert, self._client())
        self.assertEqual(result["model"], "fake-model")
