"""Tests for Sigma rule parsing and matching."""

from __future__ import annotations

import pytest

from app.sigma.parser import parse_sigma_yaml, SigmaParseError
from app.sigma.matcher import matches


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SIGMA_POWERSHELL = """
title: Suspicious PowerShell Execution
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: stable
description: Detects suspicious PowerShell with encoded command
level: high
tags:
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc '
      - '-ec '
  condition: selection
"""

SIGMA_NETWORK = """
title: RDP Brute Force
status: experimental
level: medium
tags:
  - attack.t1110
logsource:
  service: rdp
detection:
  selection:
    dest_port:
      - '3389'
  keywords:
    - Failed
    - Invalid credentials
  condition: selection and keywords
"""

SIGMA_FILTER = """
title: Suspicious Process Excluding Known Good
status: experimental
level: low
logsource:
  product: windows
detection:
  selection:
    title|contains: 'cmd.exe'
  filter:
    source_ip|startswith: '127.'
  condition: selection and not filter
"""

SIGMA_OR = """
title: Multiple Log Clearing Techniques
status: experimental
level: critical
logsource:
  product: windows
detection:
  selection_wevtutil:
    description|contains: 'wevtutil cl'
  selection_powershell:
    description|contains: 'Clear-EventLog'
  condition: 1 of selection*
"""

SIGMA_MISSING_DETECTION = """
title: Broken Rule
status: test
level: low
"""

# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------

def test_parse_basic():
    r = parse_sigma_yaml(SIGMA_POWERSHELL)
    assert r["title"] == "Suspicious PowerShell Execution"
    assert r["severity"] == "high"
    assert "T1059.001" in r["mitre_techniques"]
    assert r["log_category"] == "process_creation"
    assert "condition" in r["native_condition"]


def test_parse_network():
    r = parse_sigma_yaml(SIGMA_NETWORK)
    assert r["severity"] == "medium"
    assert r["log_service"] == "rdp"
    assert "T1110" in r["mitre_techniques"]


def test_parse_missing_detection_raises():
    with pytest.raises(SigmaParseError, match="detection"):
        parse_sigma_yaml(SIGMA_MISSING_DETECTION)


def test_parse_invalid_yaml_raises():
    with pytest.raises(SigmaParseError):
        parse_sigma_yaml(": invalid: yaml: {")


# ---------------------------------------------------------------------------
# Matcher tests
# ---------------------------------------------------------------------------

def _nc(yaml_text: str) -> dict:
    return parse_sigma_yaml(yaml_text)["native_condition"]


ALERT_POWERSHELL = {
    "title": "New process created",
    "description": "Powershell.exe launched",
    "source": "winlog",
    "source_ip": "10.0.1.5",
    "raw": {"CommandLine": "powershell.exe -EncodedCommand SGVsbG8="},
}

ALERT_RDP_FAIL = {
    "title": "Failed RDP connection",
    "description": "Invalid credentials for RDP session",
    "source": "syslog",
    "source_ip": "1.2.3.4",
    "dest_port": 3389,
    "raw": {"dest_port": "3389"},
}

ALERT_BENIGN = {
    "title": "Normal login",
    "description": "User logged in successfully",
    "source": "winlog",
    "source_ip": "192.168.1.1",
    "raw": {},
}


def test_match_powershell_hit():
    nc = _nc(SIGMA_POWERSHELL)
    assert matches(nc, ALERT_POWERSHELL) is True


def test_match_powershell_miss():
    nc = _nc(SIGMA_POWERSHELL)
    assert matches(nc, ALERT_BENIGN) is False


def test_match_and_keywords():
    nc = _nc(SIGMA_NETWORK)
    assert matches(nc, ALERT_RDP_FAIL) is True


def test_match_and_not_filter():
    nc = _nc(SIGMA_FILTER)
    alert_match = {"title": "cmd.exe launched", "source_ip": "10.0.1.5", "raw": {}}
    alert_filtered = {"title": "cmd.exe launched", "source_ip": "127.0.0.1", "raw": {}}
    assert matches(nc, alert_match) is True
    assert matches(nc, alert_filtered) is False


def test_match_one_of_selection_star():
    nc = _nc(SIGMA_OR)
    alert_wevtutil = {"title": "Log clear", "description": "wevtutil cl Security", "raw": {}}
    alert_ps = {"title": "PS command", "description": "Clear-EventLog -LogName Security", "raw": {}}
    alert_none = {"title": "Normal", "description": "nothing here", "raw": {}}
    assert matches(nc, alert_wevtutil) is True
    assert matches(nc, alert_ps) is True
    assert matches(nc, alert_none) is False
