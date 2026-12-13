"""Prometheus metrics tests (no real HTTP server needed)."""

from __future__ import annotations

import pytest
from app.metrics import (
    alerts_total,
    alerts_open,
    findings_total,
    scan_duration,
    response_actions_total,
)
from prometheus_client import REGISTRY


def _collect(metric_name: str) -> list:
    """Collect samples for a metric family by name."""
    for family in REGISTRY.collect():
        if family.name == metric_name:
            return family.samples
    return []


def test_alerts_total_increments():
    before = sum(s.value for s in _collect("soc_alerts_total"))
    alerts_total.labels(severity="high", source="suricata").inc()
    after = sum(s.value for s in _collect("soc_alerts_total"))
    assert after == before + 1


def test_alerts_open_gauge():
    alerts_open.set(5)
    samples = _collect("soc_alerts_open_total")
    assert any(s.value == 5 for s in samples)


def test_findings_total():
    before = sum(s.value for s in _collect("soc_findings_total"))
    findings_total.labels(severity="critical").inc(3)
    after = sum(s.value for s in _collect("soc_findings_total"))
    assert after == before + 3


def test_scan_duration_histogram():
    with scan_duration.labels(scanner="nmap").time():
        pass
    samples = _collect("soc_scan_duration_seconds")
    counts = [s for s in samples if "_count" in s.name]
    assert any(s.value >= 1 for s in counts)


def test_response_actions_counter():
    before = sum(s.value for s in _collect("soc_response_actions_total"))
    response_actions_total.labels(kind="routeros_block", status="executed").inc()
    after = sum(s.value for s in _collect("soc_response_actions_total"))
    assert after == before + 1
