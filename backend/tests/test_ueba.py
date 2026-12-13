"""UEBA profile + anomaly detection tests (no real hosts, no GeoIP DB)."""

from __future__ import annotations

import os
import pytest

from app.ueba.profile import build_profile, evaluate


def _alert(ip: str, hour: int = 9) -> dict:
    from datetime import datetime, timezone
    ts = datetime(2026, 12, 13, hour, 0, 0, tzinfo=timezone.utc).isoformat()
    return {"source_ip": ip, "event_time": ts, "host": "fileserver"}


def _baseline(ips: list[str], hours: list[int]) -> dict:
    events = [_alert(ip, h) for ip, h in zip(ips * 20, hours * 20)]
    return build_profile(events)


KNOWN_IPS = ["10.0.1.1", "10.0.1.2", "10.0.1.3"]
WORK_HOURS = [8, 9, 10, 11, 14, 15, 16, 17] * 5


def test_build_profile_collects_ips():
    p = build_profile([_alert("10.0.1.1"), _alert("10.0.1.2")])
    assert "10.0.1.1" in p["source_ips"]
    assert "10.0.1.2" in p["source_ips"]
    assert p["event_count"] == 2


def test_build_profile_hour_counts():
    events = [_alert("10.0.1.1", h) for h in [8, 8, 9, 10, 10, 10]]
    p = build_profile(events)
    assert p["hour_counts"][8] == 2
    assert p["hour_counts"][10] == 3
    assert p["hour_counts"][3] == 0


def test_no_anomaly_when_thin_profile():
    p = build_profile([_alert("10.0.1.1")])  # only 1 event
    result = evaluate(_alert("10.0.2.99"), p)
    assert result == []


def test_ueba01_new_host():
    p = _baseline(KNOWN_IPS, WORK_HOURS)
    result = evaluate(_alert("10.0.99.99", 9), p)
    rule_ids = [r["raw"]["rule_id"] for r in result]
    assert "UEBA-01" in rule_ids


def test_no_ueba01_known_host():
    p = _baseline(KNOWN_IPS, WORK_HOURS)
    result = evaluate(_alert("10.0.1.1", 9), p)
    rule_ids = [r["raw"]["rule_id"] for r in result]
    assert "UEBA-01" not in rule_ids


def test_ueba03_unusual_time():
    # Build profile with heavy 08-17 activity, nothing at 02:00
    p = _baseline(KNOWN_IPS, WORK_HOURS)
    result = evaluate(_alert("10.0.1.1", 2), p)
    rule_ids = [r["raw"]["rule_id"] for r in result]
    assert "UEBA-03" in rule_ids


def test_no_ueba03_during_work_hours():
    p = _baseline(KNOWN_IPS, WORK_HOURS)
    result = evaluate(_alert("10.0.1.1", 9), p)
    rule_ids = [r["raw"]["rule_id"] for r in result]
    assert "UEBA-03" not in rule_ids


def test_ueba02_new_country(monkeypatch):
    # Set up: known country PL for known IPs, new country DE for new IP
    def fake_geoip(ip: str) -> str | None:
        return "PL" if ip.startswith("10.0.1") else "DE"

    monkeypatch.setattr("app.ueba.profile._geoip_country", fake_geoip)
    p = _baseline(KNOWN_IPS, WORK_HOURS)
    # Same known IP, same known country should not trigger UEBA-02
    result_known = evaluate(_alert("10.0.1.1", 9), p)
    rule_ids_known = [r["raw"]["rule_id"] for r in result_known]
    assert "UEBA-02" not in rule_ids_known

    # New IP from new country DE
    result_new = evaluate(_alert("5.5.5.5", 9), p)
    rule_ids_new = [r["raw"]["rule_id"] for r in result_new]
    assert "UEBA-02" in rule_ids_new


def test_anomaly_has_correct_source():
    p = _baseline(KNOWN_IPS, WORK_HOURS)
    result = evaluate(_alert("10.0.99.99", 9), p)
    for r in result:
        assert r["source"] == "ueba"
        assert "T1078" in r["mitre_techniques"]
