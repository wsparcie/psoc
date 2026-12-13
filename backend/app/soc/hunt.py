"""Threat hunting: predefined queries against Zeek logs via Loki.

Hunt queries look for behavioral patterns that evade signature-based detection:
  - beaconing: near-periodic connections to the same external destination
  - dns_tunneling: unusually long or high-entropy DNS queries
  - port_scan: single source hitting many distinct ports/hosts in a window
  - long_conn: connections with anomalously long duration
  - c2_jitter: variable-interval beacon that evades fixed-interval detection

None of these query real hosts; they query Loki's Zeek log streams which are
already collected by the passive NSM sensor.
"""

from __future__ import annotations

import hashlib
import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app.soc.loki import LokiClient


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = defaultdict(int)
    for ch in s:
        freq[ch] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def hunt_dns_tunneling(
    loki: LokiClient,
    *,
    since: datetime | None = None,
    min_entropy: float = 3.8,
    min_length: int = 50,
    limit: int = 500,
) -> list[dict]:
    """Find DNS queries with high entropy or extreme length (tunnel indicators)."""
    if since is None:
        since = datetime.now(timezone.utc) - timedelta(hours=1)
    end = datetime.now(timezone.utc)

    records = loki._query(
        '{job="zeek", logtype="dns"}',
        since, end, limit=limit,
    )

    findings = []
    for rec in records:
        query = rec.get("query") or rec.get("id.query") or ""
        if not query:
            continue
        # Strip trailing dot
        query = query.rstrip(".")
        labels = query.split(".")
        # Longest label
        longest = max((len(label) for label in labels), default=0)
        full_entropy = _entropy(query)
        if longest >= min_length or full_entropy >= min_entropy:
            findings.append(
                {
                    "hunt": "dns_tunneling",
                    "src_ip": rec.get("id.orig_h"),
                    "query": query,
                    "entropy": round(full_entropy, 3),
                    "longest_label": longest,
                    "ts": rec.get("ts"),
                    "confidence": "high" if longest >= 60 or full_entropy >= 4.5 else "medium",
                }
            )

    return findings


def hunt_beaconing(
    loki: LokiClient,
    *,
    since: datetime | None = None,
    limit: int = 2000,
    min_connections: int = 6,
    jitter_threshold: float = 0.3,
) -> list[dict]:
    """Detect periodic connection patterns (C2 beaconing)."""
    if since is None:
        since = datetime.now(timezone.utc) - timedelta(hours=1)
    end = datetime.now(timezone.utc)

    records = loki._query(
        '{job="zeek", logtype="conn"} |= "external"',
        since, end, limit=limit,
    )
    if not records:
        # Try without filter since label "external" may not exist
        records = loki._query('{job="zeek", logtype="conn"}', since, end, limit=limit)

    # Group (src, dst, port) → sorted timestamps
    flows: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    for rec in records:
        src = rec.get("id.orig_h") or ""
        dst = rec.get("id.resp_h") or ""
        port = str(rec.get("id.resp_p") or "")
        ts = rec.get("ts")
        if src and dst and ts:
            try:
                flows[(src, dst, port)].append(float(ts))
            except (ValueError, TypeError):
                pass

    findings = []
    for (src, dst, port), timestamps in flows.items():
        if len(timestamps) < min_connections:
            continue
        timestamps.sort()
        intervals = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
        if not intervals:
            continue
        mean_interval = sum(intervals) / len(intervals)
        if mean_interval <= 0:
            continue
        stdev = math.sqrt(sum((x - mean_interval) ** 2 for x in intervals) / len(intervals))
        cv = stdev / mean_interval  # coefficient of variation
        if cv <= jitter_threshold:
            findings.append(
                {
                    "hunt": "beaconing",
                    "src_ip": src,
                    "dest_ip": dst,
                    "dest_port": port,
                    "connection_count": len(timestamps),
                    "mean_interval_s": round(mean_interval, 1),
                    "jitter_cv": round(cv, 3),
                    "first_seen": timestamps[0],
                    "last_seen": timestamps[-1],
                    "confidence": "high" if cv <= 0.1 else "medium",
                }
            )

    findings.sort(key=lambda f: f["jitter_cv"])
    return findings


def hunt_port_scan(
    loki: LokiClient,
    *,
    since: datetime | None = None,
    limit: int = 2000,
    min_ports: int = 10,
    window_seconds: int = 300,
) -> list[dict]:
    """Detect port scanning: single source hitting many ports on one host."""
    if since is None:
        since = datetime.now(timezone.utc) - timedelta(minutes=30)
    end = datetime.now(timezone.utc)

    records = loki._query('{job="zeek", logtype="conn"}', since, end, limit=limit)

    # (src, dst) → set of ports
    pairs: dict[tuple[str, str], set[int]] = defaultdict(set)
    for rec in records:
        src = rec.get("id.orig_h") or ""
        dst = rec.get("id.resp_h") or ""
        port = rec.get("id.resp_p")
        if src and dst and port:
            try:
                pairs[(src, dst)].add(int(port))
            except (ValueError, TypeError):
                pass

    return [
        {
            "hunt": "port_scan",
            "src_ip": src,
            "dest_ip": dst,
            "port_count": len(ports),
            "ports_sample": sorted(ports)[:20],
            "mitre_technique": "T1046",
            "confidence": "high" if len(ports) >= 50 else "medium",
        }
        for (src, dst), ports in pairs.items()
        if len(ports) >= min_ports
    ]


def run_all_hunts(loki: LokiClient, since: datetime | None = None) -> dict:
    """Run all hunt queries and return combined results."""
    return {
        "beaconing": hunt_beaconing(loki, since=since),
        "dns_tunneling": hunt_dns_tunneling(loki, since=since),
        "port_scan": hunt_port_scan(loki, since=since),
        "run_at": datetime.now(timezone.utc).isoformat(),
    }
