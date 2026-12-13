"""Tests for CT monitoring — fuzzy scoring and monitor pipeline.
All tests use fixture data. No real HTTP calls are made.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from app.ct.fuzzy import score_domain, is_suspicious
from app.ct.crtsh import CertEntry, CTError
from app.ct.monitor import scan_domain
from app.scope import Scope


SCOPE = Scope(allow=("example.com", "mybank.com"), deny=())
OWNED = ["example.com", "mybank.com"]


# ---------------------------------------------------------------------------
# Fuzzy scoring
# ---------------------------------------------------------------------------

def test_exact_match_zero():
    assert score_domain("example.com", "example.com") == 0.0


def test_homoglyph_high_score():
    # 'examp1e.com' — l→1 substitution
    s = score_domain("examp1e.com", "example.com")
    assert s >= 0.7


def test_subdomain_wrapping():
    s = score_domain("evil.example.com", "example.com")
    assert s >= 0.6


def test_keyword_insertion():
    s = score_domain("mybank-secure.com", "mybank.com")
    assert s >= 0.6


def test_unrelated_domain_low():
    s = score_domain("totallyunrelated.org", "example.com")
    assert s < 0.3


def test_is_suspicious_flag():
    suspicious, score, matched = is_suspicious("examp1e.com", OWNED)
    assert suspicious is True
    assert matched == "example.com"


def test_is_suspicious_clean():
    suspicious, score, matched = is_suspicious("google.com", OWNED)
    assert suspicious is False


# ---------------------------------------------------------------------------
# Monitor pipeline with fake crt.sh data
# ---------------------------------------------------------------------------

FAKE_CERTS = [
    CertEntry(
        cert_id=1001,
        logged_at=datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc),
        not_before=datetime(2026, 12, 13, tzinfo=timezone.utc),
        not_after=datetime(2027, 12, 13, tzinfo=timezone.utc),
        common_name="example.com",
        name_value="example.com\nwww.example.com",
        issuer_cn="12345",
    ),
    CertEntry(
        cert_id=1002,
        logged_at=datetime(2026, 12, 13, 11, 0, 0, tzinfo=timezone.utc),
        not_before=datetime(2026, 12, 13, tzinfo=timezone.utc),
        not_after=datetime(2027, 12, 13, tzinfo=timezone.utc),
        common_name="examp1e.com",   # homoglyph
        name_value="examp1e.com",
        issuer_cn="99999",
    ),
    CertEntry(
        cert_id=1003,
        logged_at=datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc),
        not_before=datetime(2026, 12, 13, tzinfo=timezone.utc),
        not_after=datetime(2027, 12, 13, tzinfo=timezone.utc),
        common_name="totallyunrelated.org",
        name_value="totallyunrelated.org",
        issuer_cn="11111",
    ),
]


def test_scan_detects_homoglyph():
    with patch("app.ct.monitor.query_crtsh", return_value=FAKE_CERTS):
        findings = scan_domain("example.com", OWNED, SCOPE)
    suspicious = [f for f in findings if "error" not in f]
    domains_found = [f["raw"]["candidate_domain"] for f in suspicious]
    assert "examp1e.com" in domains_found


def test_scan_ignores_exact_domain():
    with patch("app.ct.monitor.query_crtsh", return_value=FAKE_CERTS):
        findings = scan_domain("example.com", OWNED, SCOPE)
    domains_found = [f["raw"]["candidate_domain"] for f in findings if "error" not in f]
    assert "example.com" not in domains_found
    assert "www.example.com" not in domains_found


def test_scan_ignores_unrelated():
    with patch("app.ct.monitor.query_crtsh", return_value=FAKE_CERTS):
        findings = scan_domain("example.com", OWNED, SCOPE)
    domains_found = [f["raw"]["candidate_domain"] for f in findings if "error" not in f]
    assert "totallyunrelated.org" not in domains_found


def test_scan_ct_error_returns_error_dict():
    with patch("app.ct.monitor.query_crtsh", side_effect=CTError("crt.sh down")):
        findings = scan_domain("example.com", OWNED, SCOPE)
    assert len(findings) == 1
    assert "error" in findings[0]


def test_scan_finding_has_mitre():
    with patch("app.ct.monitor.query_crtsh", return_value=FAKE_CERTS):
        findings = scan_domain("example.com", OWNED, SCOPE)
    for f in findings:
        if "error" not in f:
            assert "T1583.001" in f["mitre_techniques"]
