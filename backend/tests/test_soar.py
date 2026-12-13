"""SOAR playbook engine tests."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app.soar.engine import _match_condition, matches_conditions


def _alert(**kwargs) -> MagicMock:
    a = MagicMock()
    for k, v in kwargs.items():
        setattr(a, k, v)
    a.raw = kwargs.get("raw", {})
    return a


# ---------------------------------------------------------------------------
# _match_condition
# ---------------------------------------------------------------------------

def test_eq_match():
    alert = _alert(severity=MagicMock(value="critical"))
    cond = {"field": "severity", "op": "eq", "value": "critical"}
    # severity is an enum mock, so test with direct string field
    alert2 = _alert(source="suricata")
    assert _match_condition(alert2, {"field": "source", "op": "eq", "value": "suricata"})


def test_eq_no_match():
    alert = _alert(source="wazuh")
    assert not _match_condition(alert, {"field": "source", "op": "eq", "value": "suricata"})


def test_neq():
    alert = _alert(source="suricata")
    assert _match_condition(alert, {"field": "source", "op": "neq", "value": "wazuh"})


def test_contains_string():
    alert = _alert(title="brute force login attempt")
    assert _match_condition(alert, {"field": "title", "op": "contains", "value": "brute force"})


def test_contains_list():
    alert = _alert(source="x")
    alert.raw = {"mitre_techniques": ["T1110", "T1059"]}
    # mitre field reads from raw
    alert.mitre = None  # let the engine do the lookup
    # monkeypatch: use raw directly
    alert2 = MagicMock()
    alert2.source = "x"
    alert2.raw = {}

    # Test with the mitre virtual field via actual engine logic
    from app.soar.engine import _get_field
    alert3 = MagicMock()
    alert3.raw = {"mitre_techniques": ["T1110"]}
    result = _get_field(alert3, "mitre")
    assert "T1110" in result


def test_in_cidr_match():
    alert = _alert(source_ip="10.0.1.5")
    assert _match_condition(alert, {"field": "source_ip", "op": "in_cidr", "value": "10.0.0.0/8"})


def test_in_cidr_no_match():
    alert = _alert(source_ip="192.168.1.1")
    assert not _match_condition(alert, {"field": "source_ip", "op": "in_cidr", "value": "10.0.0.0/8"})


def test_startswith():
    alert = _alert(title="CVE-2024-1234: RCE in foo")
    assert _match_condition(alert, {"field": "title", "op": "startswith", "value": "CVE-"})


def test_gt():
    alert = _alert(dest_port=8080)
    assert _match_condition(alert, {"field": "dest_port", "op": "gt", "value": "1024"})


def test_none_field_no_match():
    alert = _alert(source_ip=None)
    assert not _match_condition(alert, {"field": "source_ip", "op": "eq", "value": "10.0.0.1"})


def test_matches_conditions_all_must_match():
    alert = _alert(source="suricata", source_ip="10.0.1.5")
    conds = [
        {"field": "source", "op": "eq", "value": "suricata"},
        {"field": "source_ip", "op": "in_cidr", "value": "10.0.0.0/8"},
    ]
    assert matches_conditions(alert, conds)


def test_matches_conditions_one_fails():
    alert = _alert(source="wazuh", source_ip="10.0.1.5")
    conds = [
        {"field": "source", "op": "eq", "value": "suricata"},
        {"field": "source_ip", "op": "in_cidr", "value": "10.0.0.0/8"},
    ]
    assert not matches_conditions(alert, conds)


def test_matches_conditions_empty_always_true():
    alert = _alert(source="anything")
    assert matches_conditions(alert, [])


def test_dot_notation_field():
    from app.soar.engine import _get_field
    alert = MagicMock()
    alert.raw = {"username": "alice"}
    result = _get_field(alert, "raw.username")
    assert result == "alice"
