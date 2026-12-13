"""Pi-hole / AdGuard Home stats client.

Supports both Pi-hole v5/v6 API and AdGuard Home API.

Pi-hole env:
  PIHOLE_HOST       e.g. 192.168.1.2
  PIHOLE_API_KEY    Pi-hole API key (web password hash for v5)

AdGuard env:
  ADGUARD_HOST      e.g. 192.168.1.3:3000
  ADGUARD_USER      admin username
  ADGUARD_PASSWORD  admin password
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class DnsStats:
    source: str          # pihole or adguard
    total_queries: int
    blocked_queries: int
    block_percent: float
    unique_domains: int
    queries_today: int
    top_blocked: list[dict]  # [{domain, count}]


def _fetch_pihole() -> DnsStats:
    import httpx
    host = os.environ.get("PIHOLE_HOST", "")
    api_key = os.environ.get("PIHOLE_API_KEY", "")
    if not host:
        raise RuntimeError("PIHOLE_HOST not configured")
    base = f"http://{host}"
    params = {"summaryRaw": "", "auth": api_key}
    with httpx.Client(base_url=base, timeout=10) as c:
        resp = c.get("/admin/api.php", params=params)
        resp.raise_for_status()
        d = resp.json()
    total = int(d.get("dns_queries_today", 0))
    blocked = int(d.get("ads_blocked_today", 0))
    pct = float(d.get("ads_percentage_today", 0))
    unique = int(d.get("unique_domains", 0))

    top_blocked: list[dict] = []
    if api_key:
        top_params = {"getQueryTypes": "", "topItems": "10", "auth": api_key}
        try:
            tr = c.get("/admin/api.php", params=top_params)
            tb = tr.json().get("top_ads", {})
            top_blocked = [{"domain": k, "count": v} for k, v in list(tb.items())[:10]]
        except Exception:
            pass

    return DnsStats(source="pihole", total_queries=total, blocked_queries=blocked,
                    block_percent=pct, unique_domains=unique,
                    queries_today=total, top_blocked=top_blocked)


def _fetch_adguard() -> DnsStats:
    import httpx
    host = os.environ.get("ADGUARD_HOST", "")
    user = os.environ.get("ADGUARD_USER", "")
    password = os.environ.get("ADGUARD_PASSWORD", "")
    if not host:
        raise RuntimeError("ADGUARD_HOST not configured")
    with httpx.Client(base_url=f"http://{host}", auth=(user, password), timeout=10) as c:
        resp = c.get("/control/stats")
        resp.raise_for_status()
        d = resp.json()
    total = int(d.get("num_dns_queries", 0))
    blocked = int(d.get("num_blocked_filtering", 0))
    pct = round(blocked / total * 100, 1) if total else 0.0
    top_blocked_raw = d.get("top_blocked_domains") or []
    top_blocked = [{"domain": list(item.keys())[0], "count": list(item.values())[0]}
                   for item in top_blocked_raw[:10]]
    return DnsStats(source="adguard", total_queries=total, blocked_queries=blocked,
                    block_percent=pct, unique_domains=0,
                    queries_today=total, top_blocked=top_blocked)


def fetch_dns_stats() -> DnsStats:
    """Try Pi-hole first, then AdGuard."""
    if os.environ.get("PIHOLE_HOST"):
        return _fetch_pihole()
    if os.environ.get("ADGUARD_HOST"):
        return _fetch_adguard()
    raise RuntimeError("Neither PIHOLE_HOST nor ADGUARD_HOST configured")
