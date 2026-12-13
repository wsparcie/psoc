"""Kill-chain reconstruction: cluster alerts into attack sequences.

Groups alerts by source IP into tactic progressions following the MITRE ATT&CK
kill chain. Produces a structured chain showing how far an attacker progressed,
which TTPs were used, and which assets were targeted.

This module is read-only and never contacts external services.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Severity

# MITRE ATT&CK tactic ordering (kill chain progression)
TACTIC_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

# Technique → tactic mapping (selected high-signal techniques)
TECHNIQUE_TACTIC: dict[str, str] = {
    "T1595": "reconnaissance",
    "T1590": "reconnaissance",
    "T1046": "discovery",
    "T1018": "discovery",
    "T1057": "discovery",
    "T1082": "discovery",
    "T1083": "discovery",
    "T1110": "credential-access",
    "T1555": "credential-access",
    "T1078": "initial-access",
    "T1133": "initial-access",
    "T1190": "initial-access",
    "T1059": "execution",
    "T1053": "execution",
    "T1055": "privilege-escalation",
    "T1548": "privilege-escalation",
    "T1021": "lateral-movement",
    "T1210": "lateral-movement",
    "T1570": "lateral-movement",
    "T1041": "exfiltration",
    "T1048": "exfiltration",
    "T1071": "command-and-control",
    "T1095": "command-and-control",
    "T1572": "command-and-control",
    "T1486": "impact",
    "T1498": "impact",
}

_SEVERITY_SCORE = {
    Severity.critical: 4,
    Severity.high: 3,
    Severity.medium: 2,
    Severity.low: 1,
    Severity.info: 0,
}


class ChainEvent(NamedTuple):
    alert_id: int
    title: str
    tactic: str | None
    technique: str | None
    dest_ip: str | None
    event_time: datetime | None
    severity: str


def _tactic_for(techniques: list[str]) -> str | None:
    for t in techniques:
        tactic = TECHNIQUE_TACTIC.get(t.upper())
        if tactic:
            return tactic
    return None


def _tactic_index(tactic: str | None) -> int:
    if tactic is None:
        return -1
    try:
        return TACTIC_ORDER.index(tactic)
    except ValueError:
        return -1


def build_chains(
    session: Session,
    *,
    window_hours: int = 24,
    min_events: int = 2,
    since: datetime | None = None,
) -> list[dict]:
    """Group alerts by source IP into kill-chain progressions.

    Returns a list of chains, each with the source IP, ordered events,
    highest tactic reached, and an overall threat score.
    """
    if since is None:
        since = datetime.now(timezone.utc) - timedelta(hours=window_hours)

    alerts = session.execute(
        select(Alert).where(Alert.ingested_at >= since)
    ).scalars().all()

    # Group by source IP
    by_src: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        src = alert.source_ip
        if src:
            by_src[src].append(alert)

    chains = []
    for src_ip, src_alerts in by_src.items():
        if len(src_alerts) < min_events:
            continue

        events: list[ChainEvent] = []
        for a in src_alerts:
            techniques = [str(t) for t in (a.mitre or [])]
            tactic = _tactic_for(techniques)
            technique = techniques[0] if techniques else None
            events.append(
                ChainEvent(
                    alert_id=a.id,
                    title=a.title,
                    tactic=tactic,
                    technique=technique,
                    dest_ip=a.dest_ip,
                    event_time=a.event_time,
                    severity=a.severity.value,
                )
            )

        # Sort chronologically
        events.sort(key=lambda e: e.event_time or datetime.min.replace(tzinfo=timezone.utc))

        # Highest tactic reached
        highest_tactic = max(events, key=lambda e: _tactic_index(e.tactic)).tactic
        highest_index = _tactic_index(highest_tactic)

        # Threat score: sum of severity scores × (1 + tactic_index bonus)
        threat_score = sum(
            _SEVERITY_SCORE.get(Severity(e.severity), 0) * (1 + max(0, _tactic_index(e.tactic)))
            for e in events
        )

        targets = sorted({e.dest_ip for e in events if e.dest_ip})
        tactics_seen = sorted(
            {e.tactic for e in events if e.tactic},
            key=lambda t: _tactic_index(t),
        )

        chains.append(
            {
                "source_ip": src_ip,
                "event_count": len(events),
                "targets": targets,
                "tactics": tactics_seen,
                "highest_tactic": highest_tactic,
                "highest_tactic_index": highest_index,
                "threat_score": threat_score,
                "events": [
                    {
                        "alert_id": e.alert_id,
                        "title": e.title,
                        "tactic": e.tactic,
                        "technique": e.technique,
                        "dest_ip": e.dest_ip,
                        "event_time": e.event_time.isoformat() if e.event_time else None,
                        "severity": e.severity,
                    }
                    for e in events
                ],
                "first_seen": events[0].event_time.isoformat() if events[0].event_time else None,
                "last_seen": events[-1].event_time.isoformat() if events[-1].event_time else None,
            }
        )

    chains.sort(key=lambda c: c["threat_score"], reverse=True)
    return chains
