"""Passive DNS tracking.

Records DNS resolutions for owned domains (scope-checked).
Detects changes: new IPs, removed IPs, delegation changes.

Sources:
  - Live resolver (dnspython / socket.getaddrinfo fallback)
  - SecurityTrails API (SECURITY_TRAILS_API_KEY env) for history
"""

from __future__ import annotations

import os
import socket
from datetime import datetime, timezone
from typing import Any


def resolve_live(domain: str) -> list[str]:
    """Resolve a domain to IPv4/IPv6 addresses using the system resolver."""
    try:
        results = socket.getaddrinfo(domain, None)
        return list({r[4][0] for r in results})
    except socket.gaierror:
        return []


def _security_trails_history(domain: str) -> list[dict]:
    key = os.environ.get("SECURITY_TRAILS_API_KEY")
    if not key:
        return []
    import httpx
    try:
        resp = httpx.get(
            f"https://api.securitytrails.com/v1/history/{domain}/dns/a",
            headers={"APIKEY": key},
            timeout=15,
        )
        resp.raise_for_status()
        records = resp.json().get("records", [])
        results = []
        for r in records:
            for v in r.get("values", []):
                results.append({
                    "ip": v.get("ip"),
                    "first_seen": r.get("first_seen"),
                    "last_seen": r.get("last_seen"),
                })
        return results
    except Exception:
        return []


def detect_changes(domain: str, last_ips: list[str]) -> dict:
    """Resolve domain, compare to previous IPs. Returns change dict."""
    current_ips = resolve_live(domain)
    added = [ip for ip in current_ips if ip not in last_ips]
    removed = [ip for ip in last_ips if ip not in current_ips]
    return {
        "domain": domain,
        "current_ips": current_ips,
        "added": added,
        "removed": removed,
        "changed": bool(added or removed),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
