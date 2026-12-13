"""Tests for compliance deadline calculation and PDF generation."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.compliance.deadlines import compute_deadlines, DEADLINES


INCIDENT = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)


def test_nis2_deadlines():
    dl = compute_deadlines("nis2", INCIDENT)
    assert "early_warning" in dl
    assert "initial_notification" in dl
    assert "final_report" in dl
    # 24 h early warning
    assert (dl["early_warning"] - INCIDENT).total_seconds() == 24 * 3600
    # 72 h initial notification
    assert (dl["initial_notification"] - INCIDENT).total_seconds() == 72 * 3600
    # 30 days final
    assert (dl["final_report"] - INCIDENT).days == 30


def test_dora_deadlines():
    dl = compute_deadlines("dora", INCIDENT)
    assert "initial_notification" in dl
    assert "intermediate" in dl
    assert "final_report" in dl
    assert (dl["initial_notification"] - INCIDENT).total_seconds() == 4 * 3600
    assert (dl["intermediate"] - INCIDENT).total_seconds() == 24 * 3600


def test_gdpr_deadlines():
    dl = compute_deadlines("gdpr", INCIDENT)
    assert "supervisory_authority" in dl
    assert (dl["supervisory_authority"] - INCIDENT).total_seconds() == 72 * 3600
    # data subject: ASAP → None
    assert dl.get("data_subject_notification") is None


def test_ksc_same_as_nis2():
    nis2 = compute_deadlines("nis2", INCIDENT)
    ksc = compute_deadlines("ksc", INCIDENT)
    assert nis2 == ksc


def test_unknown_regulation_returns_empty():
    dl = compute_deadlines("xyz", INCIDENT)
    assert dl == {}


def test_naive_datetime_treated_as_utc():
    naive = datetime(2026, 12, 13, 10, 0, 0)
    dl = compute_deadlines("nis2", naive)
    assert dl["early_warning"].tzinfo is not None


def test_all_regulations_covered():
    for reg in ("nis2", "ksc", "gdpr", "dora"):
        dl = compute_deadlines(reg, INCIDENT)
        assert len(dl) > 0, f"no deadlines for {reg}"


# ---------------------------------------------------------------------------
# PDF generation (smoke test — just ensure it returns bytes without crashing)
# ---------------------------------------------------------------------------

def test_pdf_smoke():
    from app.compliance.pdf import render_pdf

    report = {
        "id": 1,
        "regulation": "NIS2",
        "status": "draft",
        "severity": "high",
        "title": "Ransomware on VLAN 20",
        "description": "Crypto-locker detected on file server.",
        "affected_systems": "10.0.20.5 (fileserver)",
        "root_cause": "Phishing email attachment.",
        "impact": "File server encrypted. 2 h downtime.",
        "containment_actions": "Isolated VM, restored from backup.",
        "lessons_learned": "Enable macro blocking.",
        "incident_at": INCIDENT,
        "created_at": INCIDENT,
        "submitted_at": None,
        "closed_at": None,
        "created_by": "analyst",
        "submitted_by": None,
        "deadlines": compute_deadlines("nis2", INCIDENT),
    }
    pdf = render_pdf(report)
    assert pdf[:4] == b"%PDF"
    assert len(pdf) > 1000
