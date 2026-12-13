"""Detection regression analysis tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.soc.regression import (
    TechniqueStatus,
    build_regression_report,
    report_to_dict,
)


def _run(detected: bool, days_ago: int) -> MagicMock:
    r = MagicMock()
    r.detected = detected
    r.ran_at = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return r


def _test(technique_id: str, name: str, runs: list) -> MagicMock:
    t = MagicMock()
    t.id = id(t)
    t.technique_id = technique_id
    t.name = name
    return t, runs


def _mock_session(tests_and_runs: list[tuple]) -> MagicMock:
    session = MagicMock()
    tests = [t for t, _ in tests_and_runs]
    all_runs = []
    for test, runs in tests_and_runs:
        for r in runs:
            r.test_id = test.id
            all_runs.append(r)

    call_count = [0]

    def execute(q):
        result = MagicMock()
        if call_count[0] == 0:
            result.scalars.return_value.all.return_value = tests
        else:
            result.scalars.return_value.all.return_value = all_runs
        call_count[0] += 1
        return result

    session.execute = execute
    return session


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_passing_technique():
    t1, runs1 = _test("T1059", "Command exec", [_run(True, 5)])
    session = _mock_session([(t1, runs1)])
    report = build_regression_report(session, window_days=30)
    assert len(report.passing) == 1
    assert len(report.regressed) == 0
    assert report.covered_techniques == 1


def test_regressed_technique():
    # Detected 60 days ago (outside 30-day window), not recently
    t1, runs1 = _test("T1059", "Command exec", [_run(True, 60), _run(False, 5)])
    session = _mock_session([(t1, runs1)])
    report = build_regression_report(session, window_days=30)
    assert len(report.regressed) == 1
    assert report.regressed[0].technique_id == "T1059"


def test_never_detected():
    t1, runs1 = _test("T1003", "Credential dump", [_run(False, 5)])
    session = _mock_session([(t1, runs1)])
    report = build_regression_report(session, window_days=30)
    assert len(report.never_detected) == 1


def test_no_runs_is_never_detected():
    t1, runs1 = _test("T1190", "Exploit PFA", [])
    session = _mock_session([(t1, runs1)])
    report = build_regression_report(session, window_days=30)
    assert len(report.never_detected) == 1
    assert report.never_detected[0].total_runs == 0


def test_coverage_pct():
    t1, r1 = _test("T1059", "cmd", [_run(True, 5)])
    t2, r2 = _test("T1003", "cred", [_run(False, 5)])
    session = _mock_session([(t1, r1), (t2, r2)])
    report = build_regression_report(session)
    assert report.total_techniques == 2
    assert report.covered_techniques == 1
    assert report.coverage_pct == 50.0


def test_report_to_dict():
    t1, r1 = _test("T1059", "cmd", [_run(True, 5)])
    session = _mock_session([(t1, r1)])
    report = build_regression_report(session)
    d = report_to_dict(report)
    assert "coverage_pct" in d
    assert "regressed" in d
    assert "never_detected" in d
    assert "passing" in d


def test_multiple_techniques_mixed():
    t1, r1 = _test("T1059", "cmd", [_run(True, 5)])          # passing
    t2, r2 = _test("T1003", "cred", [_run(True, 60)])         # regressed
    t3, r3 = _test("T1190", "pfa", [])                        # never detected
    session = _mock_session([(t1, r1), (t2, r2), (t3, r3)])
    report = build_regression_report(session, window_days=30)
    assert len(report.passing) == 1
    assert len(report.regressed) == 1
    assert len(report.never_detected) == 1
