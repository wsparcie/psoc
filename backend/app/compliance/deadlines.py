"""Deadline calculation for incident notification regulations."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone


DEADLINES: dict[str, dict[str, int]] = {
    # NIS2 Art. 23: 24 h early warning, 72 h initial notification, 1 month final
    "nis2": {
        "early_warning_hours": 24,
        "initial_notification_hours": 72,
        "final_report_days": 30,
    },
    # KSC (Polish NIS2 transposition) — same windows as NIS2
    "ksc": {
        "early_warning_hours": 24,
        "initial_notification_hours": 72,
        "final_report_days": 30,
    },
    # GDPR Art. 33: 72 h to supervisory authority; Art. 34: without undue delay to data subjects
    "gdpr": {
        "supervisory_authority_hours": 72,
        "data_subject_notification_hours": 0,  # without undue delay (treat as ASAP)
    },
    # DORA Art. 19: 4 h initial, 24 h intermediate, 1 month final
    "dora": {
        "initial_notification_hours": 4,
        "intermediate_hours": 24,
        "final_report_days": 30,
    },
}


def compute_deadlines(regulation: str, incident_at: datetime) -> dict[str, datetime | None]:
    cfg = DEADLINES.get(regulation, {})
    if incident_at.tzinfo is None:
        incident_at = incident_at.replace(tzinfo=timezone.utc)
    result: dict[str, datetime | None] = {}
    for key, value in cfg.items():
        if key.endswith("_hours"):
            label = key.replace("_hours", "")
            result[label] = incident_at + timedelta(hours=value) if value else None
        elif key.endswith("_days"):
            label = key.replace("_days", "")
            result[label] = incident_at + timedelta(days=value)
    return result
