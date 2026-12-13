"""Tests for syslog, Windows Event Log, and CEF parsers."""

from __future__ import annotations

from app.soc.syslog_parser import parse_syslog
from app.soc.winevt_parser import parse_winlog_xml
from app.soc.cef_parser import parse_cef


# ---------------------------------------------------------------------------
# Syslog RFC 5424
# ---------------------------------------------------------------------------

RFC5424_LINE = (
    '<34>1 2026-12-13T10:00:00Z myhostname su - ID47 - '
    'Invalid password for root from 10.0.1.5'
)

RFC3164_LINE = (
    '<38>Dec 13 10:00:00 fileserver sshd[1234]: '
    'Failed password for admin from 10.0.2.3 port 22 ssh2'
)

SYSLOG_BARE = "Something happened on the system"


def test_syslog_5424_basic():
    r = parse_syslog(RFC5424_LINE)
    assert r is not None
    assert r["source"] == "syslog"
    assert "myhostname" in (r["source_ip"] or "") or r["raw"]["hostname"] == "myhostname"
    assert "Invalid password" in r["title"] or "Invalid password" in r["description"]
    assert r["severity"] in ("low", "medium", "high", "critical")


def test_syslog_3164_basic():
    r = parse_syslog(RFC3164_LINE)
    assert r is not None
    assert r["source"] == "syslog"
    assert r["event_time"] is not None
    # Failed password → keyword bump
    assert r["severity"] in ("medium", "high")


def test_syslog_blank_returns_none():
    assert parse_syslog("") is None
    assert parse_syslog("   ") is None


def test_syslog_bare_line():
    r = parse_syslog(SYSLOG_BARE)
    assert r is not None
    assert r["source"] == "syslog"


def test_syslog_attack_keyword_bumps_severity():
    line = '<13>1 2026-12-13T10:00:00Z host app - - - exploit detected in payload'
    r = parse_syslog(line)
    assert r is not None
    assert r["severity"] in ("high", "critical")


# ---------------------------------------------------------------------------
# Windows Event Log XML
# ---------------------------------------------------------------------------

WIN_4625 = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-12-13T10:00:00.000000000Z"/>
    <Computer>DESKTOP-01</Computer>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="SubjectUserName">jdoe</Data>
    <Data Name="SubjectDomainName">LAB</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="IpAddress">10.0.1.100</Data>
    <Data Name="IpPort">54321</Data>
  </EventData>
</Event>
"""

WIN_1102 = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Eventlog"/>
    <EventID>1102</EventID>
    <TimeCreated SystemTime="2026-12-13T10:05:00.000000000Z"/>
    <Computer>DC-01</Computer>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="SubjectUserName">attacker</Data>
  </EventData>
</Event>
"""

WIN_UNKNOWN = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>9999</EventID>
    <TimeCreated SystemTime="2026-12-13T10:00:00Z"/>
    <Computer>HOST</Computer>
  </System>
</Event>
"""


def test_winlog_4625_failed_logon():
    r = parse_winlog_xml(WIN_4625)
    assert r is not None
    assert r["source"] == "winlog"
    assert r["severity"] == "medium"
    assert "T1110" in r["mitre_techniques"]
    assert r["source_ip"] == "10.0.1.100"
    assert r["dest_port"] == 54321


def test_winlog_1102_critical():
    r = parse_winlog_xml(WIN_1102)
    assert r is not None
    assert r["severity"] == "critical"
    assert "T1070.001" in r["mitre_techniques"]


def test_winlog_unknown_event_id_returns_none():
    assert parse_winlog_xml(WIN_UNKNOWN) is None


def test_winlog_invalid_xml_returns_none():
    assert parse_winlog_xml("not xml at all <<>>") is None


# ---------------------------------------------------------------------------
# CEF
# ---------------------------------------------------------------------------

CEF_LINE = (
    "CEF:0|Palo Alto Networks|PAN-OS|10.1|threat/url|URL Filtering Block|7|"
    "src=10.0.1.5 dst=1.2.3.4 dpt=443 proto=TCP "
    "rt=1734087600000 msg=Blocked phishing URL cs1=T1566"
)

CEF_LOW = (
    "CEF:0|FortiGate|FortiOS|7.0|00001|General Log|2|"
    "src=10.0.2.6 dst=10.0.3.1 dpt=80 proto=TCP"
)

CEF_GARBAGE = "not a cef line"


def test_cef_basic():
    r = parse_cef(CEF_LINE)
    assert r is not None
    assert r["source"] == "cef"
    assert r["severity"] == "high"
    assert r["source_ip"] == "10.0.1.5"
    assert r["dest_ip"] == "1.2.3.4"
    assert r["dest_port"] == 443
    assert "T1566" in r["mitre_techniques"]
    assert "Blocked phishing URL" in r["description"]


def test_cef_low_severity():
    r = parse_cef(CEF_LOW)
    assert r is not None
    assert r["severity"] in ("info", "low")


def test_cef_non_cef_returns_none():
    assert parse_cef(CEF_GARBAGE) is None


def test_cef_no_mitre_when_absent():
    r = parse_cef(CEF_LOW)
    assert r is not None
    assert r["mitre_techniques"] == []
