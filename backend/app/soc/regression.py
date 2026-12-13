"""Detection regression analysis.

Analyses DetectionRun history to identify:
- Techniques with no recent successful detection (regressed)
- Techniques never tested
- Coverage summary per MITRE tactic

A "regression" is a technique that was successfully detected in a previous
run but has not been detected in any run in the last `window_days` days.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DetectionRun, DetectionTest


@dataclass
class TechniqueStatus:
    technique_id: str
    test_name: str
    last_detected_at: datetime | None
    last_run_at: datetime | None
    total_runs: int
    detected_runs: int
    regressed: bool
    never_detected: bool


@dataclass
class RegressionReport:
    generated_at: datetime
    window_days: int
    total_techniques: int
    covered_techniques: int
    regressed: list[TechniqueStatus] = field(default_factory=list)
    never_detected: list[TechniqueStatus] = field(default_factory=list)
    passing: list[TechniqueStatus] = field(default_factory=list)

    @property
    def coverage_pct(self) -> float:
        if self.total_techniques == 0:
            return 0.0
        return round(self.covered_techniques / self.total_techniques * 100, 1)


def build_regression_report(session: Session, window_days: int = 30) -> RegressionReport:
    """Return a regression report for all detection tests."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)
    tests = session.execute(select(DetectionTest)).scalars().all()
    runs_by_test: dict[int, list[DetectionRun]] = {}
    all_runs = session.execute(select(DetectionRun)).scalars().all()
    for run in all_runs:
        runs_by_test.setdefault(run.test_id, []).append(run)

    report = RegressionReport(
        generated_at=datetime.now(timezone.utc),
        window_days=window_days,
        total_techniques=len(tests),
        covered_techniques=0,
    )

    for test in tests:
        runs = sorted(runs_by_test.get(test.id, []), key=lambda r: r.ran_at)
        total_runs = len(runs)
        detected_runs = sum(1 for r in runs if r.detected)
        last_run = runs[-1].ran_at if runs else None
        last_detected = max(
            (r.ran_at for r in runs if r.detected), default=None
        )
        # ever detected?
        ever_detected = detected_runs > 0
        # detected recently (within window)?
        recent_detected = any(
            r.detected for r in runs if r.ran_at >= cutoff
        )
        # regressed = was detected before but not recently
        regressed = ever_detected and not recent_detected
        never_det = not ever_detected

        status = TechniqueStatus(
            technique_id=test.technique_id,
            test_name=test.name,
            last_detected_at=last_detected,
            last_run_at=last_run,
            total_runs=total_runs,
            detected_runs=detected_runs,
            regressed=regressed,
            never_detected=never_det,
        )
        if regressed:
            report.regressed.append(status)
        elif never_det:
            report.never_detected.append(status)
        else:
            report.passing.append(status)
            report.covered_techniques += 1

    return report


def report_to_dict(report: RegressionReport) -> dict:
    def _status(s: TechniqueStatus) -> dict:
        return {
            "technique_id": s.technique_id,
            "test_name": s.test_name,
            "last_detected_at": s.last_detected_at.isoformat() if s.last_detected_at else None,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
            "total_runs": s.total_runs,
            "detected_runs": s.detected_runs,
            "regressed": s.regressed,
            "never_detected": s.never_detected,
        }
    return {
        "generated_at": report.generated_at.isoformat(),
        "window_days": report.window_days,
        "total_techniques": report.total_techniques,
        "covered_techniques": report.covered_techniques,
        "coverage_pct": report.coverage_pct,
        "regressed_count": len(report.regressed),
        "never_detected_count": len(report.never_detected),
        "regressed": [_status(s) for s in report.regressed],
        "never_detected": [_status(s) for s in report.never_detected],
        "passing": [_status(s) for s in report.passing],
    }
