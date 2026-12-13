"""Patch queue priority scoring tests."""

from __future__ import annotations

import pytest

from app.cve.patch_queue import _priority


def test_critical_kev_max_priority():
    score = _priority(cvss=10.0, is_kev=True, epss=1.0, criticality="critical")
    assert score == 100.0


def test_low_cvss_no_kev():
    score = _priority(cvss=3.0, is_kev=False, epss=0.0, criticality="low")
    assert score < 50


def test_kev_bonus_adds_30():
    without = _priority(cvss=5.0, is_kev=False, epss=0.0, criticality="medium")
    with_kev = _priority(cvss=5.0, is_kev=True, epss=0.0, criticality="medium")
    assert with_kev - without == 30


def test_epss_bonus():
    without = _priority(cvss=5.0, is_kev=False, epss=0.0, criticality="medium")
    with_epss = _priority(cvss=5.0, is_kev=False, epss=1.0, criticality="medium")
    assert with_epss - without == pytest.approx(20.0)


def test_criticality_bonus_ordering():
    crit = _priority(5.0, False, 0.0, "critical")
    high = _priority(5.0, False, 0.0, "high")
    medium = _priority(5.0, False, 0.0, "medium")
    low = _priority(5.0, False, 0.0, "low")
    assert crit > high > medium > low


def test_none_cvss_treated_as_zero():
    score = _priority(None, False, None, "medium")
    assert score >= 0


def test_capped_at_100():
    score = _priority(cvss=10.0, is_kev=True, epss=1.0, criticality="critical")
    assert score <= 100.0
