"""Tests for CISA KEV + EPSS enrichment (no real HTTP calls)."""

from __future__ import annotations

import pytest
from unittest.mock import MagicMock, patch

from app.cve.kev_enrich import (
    CveEnrichment,
    _fetch_kev,
    _fetch_epss,
    kev_check,
    vuln02_alerts,
    clear_cache,
)

# ---------------------------------------------------------------------------
# Fixture payloads
# ---------------------------------------------------------------------------

FAKE_KEV_PAYLOAD = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-1234",
            "dueDate": "2024-06-01",
            "vendorProject": "Acme Corp",
            "product": "SuperRouter",
        },
        {
            "cveID": "CVE-2023-9999",
            "dueDate": "2023-12-01",
            "vendorProject": "CoolOS",
            "product": "Kernel",
        },
    ]
}

FAKE_EPSS_RESPONSE = {
    "data": [
        {"cve": "CVE-2024-1234", "epss": "0.9123"},
        {"cve": "CVE-2023-9999", "epss": "0.5000"},
    ]
}


# ---------------------------------------------------------------------------
# _fetch_kev
# ---------------------------------------------------------------------------

def test_fetch_kev_parses_correctly():
    mock_resp = MagicMock()
    mock_resp.json.return_value = FAKE_KEV_PAYLOAD
    with patch("httpx.get", return_value=mock_resp):
        result = _fetch_kev()
    assert "CVE-2024-1234" in result
    assert result["CVE-2024-1234"]["due_date"] == "2024-06-01"
    assert result["CVE-2024-1234"]["vendor"] == "Acme Corp"


def test_fetch_kev_empty_catalogue():
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"vulnerabilities": []}
    with patch("httpx.get", return_value=mock_resp):
        result = _fetch_kev()
    assert result == {}


# ---------------------------------------------------------------------------
# _fetch_epss
# ---------------------------------------------------------------------------

def test_fetch_epss_empty_list():
    result = _fetch_epss([])
    assert result == {}


def test_fetch_epss_parses_scores():
    mock_resp = MagicMock()
    mock_resp.json.return_value = FAKE_EPSS_RESPONSE
    with patch("httpx.get", return_value=mock_resp):
        result = _fetch_epss(["CVE-2024-1234", "CVE-2023-9999"])
    assert abs(result["CVE-2024-1234"] - 0.9123) < 0.001
    assert abs(result["CVE-2023-9999"] - 0.5000) < 0.001


# ---------------------------------------------------------------------------
# kev_check
# ---------------------------------------------------------------------------

def test_kev_check_known():
    clear_cache()
    with patch("app.cve.kev_enrich._fetch_kev", return_value={"CVE-2024-1234": {"due_date": "2024-06-01", "vendor": "Acme", "product": "SR"}}), \
         patch("app.cve.kev_enrich._fetch_epss", return_value={"CVE-2024-1234": 0.95}):
        results = kev_check(["CVE-2024-1234"])
    assert results[0].is_kev is True
    assert results[0].kev_due_date == "2024-06-01"
    assert abs(results[0].epss_score - 0.95) < 0.001


def test_kev_check_unknown():
    clear_cache()
    with patch("app.cve.kev_enrich._fetch_kev", return_value={}), \
         patch("app.cve.kev_enrich._fetch_epss", return_value={}):
        results = kev_check(["CVE-9999-0000"])
    assert results[0].is_kev is False
    assert results[0].epss_score is None


# ---------------------------------------------------------------------------
# vuln02_alerts
# ---------------------------------------------------------------------------

def test_vuln02_alerts_generates_for_kev():
    kev_cve = CveEnrichment(
        cve_id="CVE-2024-1234",
        is_kev=True,
        kev_due_date="2024-06-01",
        kev_vendor="Acme",
        kev_product="SR",
        epss_score=0.95,
    )
    alerts = vuln02_alerts("10.0.1.5", [kev_cve])
    assert len(alerts) == 1
    assert alerts[0]["source"] == "kev"
    assert "CVE-2024-1234" in alerts[0]["title"]
    assert alerts[0]["raw"]["is_kev"] is True


def test_vuln02_alerts_skips_non_kev():
    non_kev = CveEnrichment(cve_id="CVE-9999-0000", is_kev=False)
    alerts = vuln02_alerts("10.0.1.5", [non_kev])
    assert alerts == []


def test_vuln02_alerts_mitre_technique():
    kev_cve = CveEnrichment(cve_id="CVE-2024-1234", is_kev=True, kev_vendor="X", kev_product="Y")
    alerts = vuln02_alerts("10.0.1.5", [kev_cve])
    assert "T1190" in alerts[0]["mitre_techniques"]
