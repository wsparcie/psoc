"""Tests for alert enrichment: RouterOS, Loki, OUI, subnet classification."""

import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import Alert, Severity
from app.soc.enrichment import enrich_alert
from app.soc.loki import LokiClient
from app.soc.oui import lookup_vendor
from app.soc.routeros import DeviceInfo, RouterOSClient

# ---------------------------------------------------------------------------
# Fixtures: recorded API responses
# ---------------------------------------------------------------------------

ARP_FIXTURE = [
    {"address": "10.0.10.104", "mac-address": "FC:DE:90:A8:81:4F", "interface": "bridge-vlan10"},
    {"address": "10.0.20.80", "mac-address": "00:50:56:AB:CD:EF", "interface": "bridge-vlan20"},
]

DHCP_FIXTURE = [
    {
        "address": "10.0.10.104",
        "mac-address": "FC:DE:90:A8:81:4F",
        "host-name": "Galaxy-A71",
        "server": "dhcp-vlan10",
        "status": "bound",
        "last-seen": "3h44m12s",
    },
    {
        "address": "10.0.10.107",
        "mac-address": "D0:C6:37:D5:1E:7A",
        "host-name": "DESKTOP-UK1ALGK",
        "server": "dhcp-vlan10",
        "status": "bound",
        "last-seen": "2h49m55s",
    },
]

LOKI_CONN_FIXTURE = [
    {"id.orig_h": "10.0.10.104", "id.resp_h": "10.173.189.1", "proto": "udp", "id.resp_p": 53},
]

LOKI_DNS_FIXTURE = [
    {"id.orig_h": "10.0.10.104", "query": "google.com.onion", "qtype": "A"},
]


class FakeRouterOS:
    def __init__(self, arp, leases):
        self._arp = arp
        self._leases = leases

    def lookup_ip(self, ip: str) -> DeviceInfo:
        info = DeviceInfo(ip=ip)
        for row in self._arp:
            if row.get("address") == ip:
                info.mac_address = row.get("mac-address")
        for row in self._leases:
            if row.get("address") == ip or row.get("mac-address") == info.mac_address:
                info.hostname = row.get("host-name")
                info.dhcp_server = row.get("server")
                info.dhcp_status = row.get("status")
                info.last_seen = row.get("last-seen")
                break
        return info


class FakeLoki:
    def __init__(self, flows, dns):
        self._flows = flows
        self._dns = dns

    def flows_for_ip(self, ip, event_time, window_seconds=120):
        return [f for f in self._flows if ip in str(f)]

    def dns_for_ip(self, ip, event_time, window_seconds=120):
        return [d for d in self._dns if ip in str(d)]

    def find_colocated_device(self, unknown_ip, vlan_ip_prefix, event_time, window_seconds=120):
        for flow in self._flows:
            orig = flow.get("id.orig_h")
            resp = flow.get("id.resp_h")
            for candidate in (orig, resp):
                if candidate and candidate != unknown_ip and candidate.startswith(vlan_ip_prefix):
                    return {"ip": candidate, "flow": flow}
        return None


class OUITest(unittest.TestCase):
    def test_known_vendor(self):
        self.assertEqual(lookup_vendor("FC:DE:90:A8:81:4F"), "Samsung")

    def test_unknown_vendor(self):
        self.assertIsNone(lookup_vendor("AA:BB:CC:11:22:33"))

    def test_dash_separator(self):
        self.assertEqual(lookup_vendor("FC-DE-90-A8-81-4F"), "Samsung")

    def test_empty(self):
        self.assertIsNone(lookup_vendor(""))


class RouterOSClientTest(unittest.TestCase):
    def test_lookup_known_ip(self):
        client = FakeRouterOS(ARP_FIXTURE, DHCP_FIXTURE)
        info = client.lookup_ip("10.0.10.104")
        self.assertEqual(info.mac_address, "FC:DE:90:A8:81:4F")
        self.assertEqual(info.hostname, "Galaxy-A71")
        self.assertEqual(info.dhcp_status, "bound")

    def test_lookup_unknown_ip(self):
        client = FakeRouterOS(ARP_FIXTURE, DHCP_FIXTURE)
        info = client.lookup_ip("10.0.10.199")
        self.assertIsNone(info.mac_address)
        self.assertIsNone(info.hostname)


class LokiClientTest(unittest.TestCase):
    def test_find_colocated(self):
        loki = FakeLoki(LOKI_CONN_FIXTURE, LOKI_DNS_FIXTURE)
        event_time = datetime(2026, 2, 3, 11, 57, 29, tzinfo=timezone.utc)
        result = loki.find_colocated_device("10.173.189.1", "10.0.", event_time)
        self.assertIsNotNone(result)
        self.assertEqual(result["ip"], "10.0.10.104")


class EnrichmentTest(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(engine)
        self.Session = sessionmaker(bind=engine, expire_on_commit=False)
        self.session = self.Session()

    def tearDown(self):
        self.session.close()

    def _make_alert(self, source_ip: str, vlan_id: int | None = None) -> Alert:
        alert = Alert(
            source="suricata",
            external_id="test-1",
            title="ET DNS Query for .onion",
            severity=Severity.high,
            source_ip=source_ip,
            dest_ip="10.173.189.1",
            vlan_id=vlan_id,
            event_time=datetime(2026, 2, 3, 11, 57, 29, tzinfo=timezone.utc),
        )
        self.session.add(alert)
        self.session.flush()
        return alert

    def test_tunnel_ip_identified_via_loki(self):
        """VPN tunnel IP should be identified as such, with colocated WiFi IP."""
        alert = self._make_alert("10.173.189.16", vlan_id=10)
        routeros = FakeRouterOS(ARP_FIXTURE, DHCP_FIXTURE)
        loki = FakeLoki(LOKI_CONN_FIXTURE, LOKI_DNS_FIXTURE)
        import os
        os.environ["KNOWN_SUBNETS"] = "10.0.10.0/24,10.0.20.0/24"
        try:
            enrich_alert(self.session, alert, routeros=routeros, loki=loki)
        finally:
            del os.environ["KNOWN_SUBNETS"]
        self.assertFalse(alert.subnet_known)
        self.assertEqual(alert.classification, "vpn_tunnel_ip")
        self.assertEqual(alert.device_ip, "10.0.10.104")
        self.assertIsNotNone(alert.enrichment)

    def test_known_host_identified(self):
        """Known-subnet IP should be enriched with hostname and MAC vendor."""
        alert = self._make_alert("10.0.10.104", vlan_id=10)
        routeros = FakeRouterOS(ARP_FIXTURE, DHCP_FIXTURE)
        loki = FakeLoki([], [])
        import os
        os.environ["KNOWN_SUBNETS"] = "10.0.10.0/24,10.0.20.0/24"
        try:
            enrich_alert(self.session, alert, routeros=routeros, loki=loki)
        finally:
            del os.environ["KNOWN_SUBNETS"]
        self.assertTrue(alert.subnet_known)
        self.assertEqual(alert.mac_address, "FC:DE:90:A8:81:4F")
        self.assertEqual(alert.mac_vendor, "Samsung")
        self.assertEqual(alert.device_hostname, "Galaxy-A71")
        self.assertEqual(alert.classification, "identified_device")

    def test_unknown_subnet_no_clients(self):
        """Without RouterOS or Loki, should still classify unknown subnet."""
        alert = self._make_alert("10.173.189.16", vlan_id=10)
        import os
        os.environ["KNOWN_SUBNETS"] = "10.0.10.0/24,10.0.20.0/24"
        try:
            enrich_alert(self.session, alert, routeros=None, loki=None)
        finally:
            del os.environ["KNOWN_SUBNETS"]
        self.assertFalse(alert.subnet_known)
        self.assertEqual(alert.classification, "unknown_subnet")
