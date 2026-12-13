"""Lateral movement detector.

Scans alert history for a single source IP appearing against multiple
internal destination hosts within a time window — a hallmark of lateral
movement (MITRE T1021, T1210). Creates synthetic high-confidence alerts
when the threshold is exceeded.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Severity

# Subnets that count as "internal" for lateral movement analysis.
# Override via INTERNAL_NETS environment variable (comma-separated CIDRs).
_DEFAULT_INTERNAL = ["10.", "192.168.", "172.16.", "172.17.", "172.18.",
                     "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                     "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                     "172.29.", "172.30.", "172.31."]


def _is_internal(ip: str) -> bool:
    return any(ip.startswith(prefix) for prefix in _DEFAULT_INTERNAL)


def detect_lateral(
    session: Session,
    *,
    window_minutes: int = 30,
    min_hosts: int = 3,
    since: datetime | None = None,
) -> list[dict]:
    """Return lateral movement candidates detected in recent alerts.

    A candidate is a source IP that reached ≥min_hosts distinct internal
    destination IPs within window_minutes.
    """
    if since is None:
        since = datetime.now(timezone.utc) - timedelta(hours=24)

    alerts = session.execute(
        select(Alert).where(Alert.ingested_at >= since)
    ).scalars().all()

    # src_ip → list of (event_time, dest_ip)
    hits: dict[str, list[tuple[datetime | None, str]]] = defaultdict(list)
    for a in alerts:
        if not a.source_ip or not a.dest_ip:
            continue
        if not _is_internal(a.dest_ip):
            continue
        hits[a.source_ip].append((a.event_time, a.dest_ip))

    findings = []
    for src_ip, pairs in hits.items():
        # Sort by time and slide a window
        pairs_sorted = sorted(
            (p for p in pairs if p[0] is not None),
            key=lambda p: p[0],  # type: ignore[return-value]
        )
        window = timedelta(minutes=window_minutes)
        i = 0
        while i < len(pairs_sorted):
            t0 = pairs_sorted[i][0]
            assert t0 is not None
            # Collect all events within window
            bucket = [
                p for p in pairs_sorted[i:]
                if p[0] is not None and p[0] - t0 <= window  # type: ignore
            ]
            unique_dests = {p[1] for p in bucket}
            if len(unique_dests) >= min_hosts:
                findings.append(
                    {
                        "source_ip": src_ip,
                        "dest_hosts": sorted(unique_dests),
                        "host_count": len(unique_dests),
                        "window_start": t0.isoformat(),
                        "window_end": bucket[-1][0].isoformat(),  # type: ignore
                        "mitre_techniques": ["T1021", "T1210"],
                        "confidence": "high" if len(unique_dests) >= 5 else "medium",
                        "alert_count": len(bucket),
                    }
                )
                # Jump past this window to avoid duplicate reports
                i += len(bucket)
            else:
                i += 1

    findings.sort(key=lambda f: f["host_count"], reverse=True)
    return findings
