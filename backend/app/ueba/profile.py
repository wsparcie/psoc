"""UEBA behavioral profile builder and evaluator.

Builds per-account/host profiles from historical alerts. Evaluates new
alerts against those profiles and generates UEBA-01/02/03 anomaly alerts.

Profile keys:
  - source_ips: set of seen source IPs
  - countries:  set of seen 2-letter country codes (via GeoIP2 or env override)
  - hour_counts: 24-element list of alert counts per hour-of-day

Anomaly types:
  UEBA-01  new_host      — source_ip never seen for this account/host
  UEBA-02  new_country   — country never seen (only when GeoIP available)
  UEBA-03  unusual_time  — hour-of-day in bottom 5% of activity histogram
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any


# Minimum events before we start raising anomalies
_MIN_EVENTS = 10

# How many hours of silence = "unusual time" (bottom N of 24-hour histogram)
_UNUSUAL_HOUR_PERCENTILE = 0.05


def _geoip_country(ip: str) -> str | None:
    """Return ISO country code for an IP. Uses env GEOIP_COUNTRY_<IP> for tests.
    Returns None when GeoIP is unavailable (no geoip2 / no DB).
    """
    # Test hook: GEOIP_COUNTRY_1_2_3_4=US
    env_key = "GEOIP_COUNTRY_" + ip.replace(".", "_")
    override = os.environ.get(env_key)
    if override:
        return override.upper()

    try:
        import geoip2.database  # type: ignore[import]
        db_path = os.environ.get("GEOIP2_DB", "/usr/share/GeoIP/GeoLite2-Country.mmdb")
        with geoip2.database.Reader(db_path) as reader:
            return reader.country(ip).country.iso_code
    except Exception:
        return None


def build_profile(events: list[dict]) -> dict:
    """Build a behavioral profile from a list of normalized alert dicts."""
    source_ips: set[str] = set()
    countries: set[str] = set()
    hour_counts = [0] * 24

    for ev in events:
        ip = ev.get("source_ip")
        if ip:
            source_ips.add(ip)
            cc = _geoip_country(ip)
            if cc:
                countries.add(cc)
        ts = ev.get("event_time")
        if ts:
            try:
                dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                hour_counts[dt.hour] += 1
            except (ValueError, IndexError):
                pass

    return {
        "source_ips": sorted(source_ips),
        "countries": sorted(countries),
        "hour_counts": hour_counts,
        "event_count": len(events),
    }


def _unusual_hour(hour: int, hour_counts: list[int]) -> bool:
    total = sum(hour_counts)
    if total < _MIN_EVENTS:
        return False
    threshold = total * _UNUSUAL_HOUR_PERCENTILE
    return hour_counts[hour] <= threshold


def evaluate(alert: dict, profile: dict) -> list[dict]:
    """Return list of UEBA anomaly alert dicts for a new alert vs a profile.
    Returns [] when no anomaly detected or profile is too thin.
    """
    if profile.get("event_count", 0) < _MIN_EVENTS:
        return []

    anomalies: list[dict] = []
    ip = alert.get("source_ip")
    ts_raw = alert.get("event_time")
    subject = alert.get("host") or ip or "unknown"

    # UEBA-01: new host/IP
    if ip and ip not in profile.get("source_ips", []):
        anomalies.append(_make_alert(
            "UEBA-01",
            f"UEBA: new source IP {ip} for {subject}",
            f"Source IP {ip} has never been seen for {subject} in the behavioral baseline "
            f"({profile['event_count']} historical events).",
            alert,
            "new_host",
        ))

    # UEBA-02: new country
    if ip:
        cc = _geoip_country(ip)
        known = profile.get("countries", [])
        if cc and known and cc not in known:
            anomalies.append(_make_alert(
                "UEBA-02",
                f"UEBA: new country {cc} for {subject}",
                f"Login/event from country {cc} never seen before for {subject}. "
                f"Known countries: {', '.join(known)}.",
                alert,
                "new_country",
            ))

    # UEBA-03: unusual hour
    if ts_raw:
        try:
            dt = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
            if _unusual_hour(dt.hour, profile["hour_counts"]):
                anomalies.append(_make_alert(
                    "UEBA-03",
                    f"UEBA: unusual time {dt.hour:02d}:xx for {subject}",
                    f"Event at hour {dt.hour:02d}:xx is statistically unusual for {subject} "
                    f"(bottom {int(_UNUSUAL_HOUR_PERCENTILE * 100)}% of activity histogram).",
                    alert,
                    "unusual_time",
                ))
        except ValueError:
            pass

    return anomalies


def _make_alert(rule_id: str, title: str, description: str, source_alert: dict, ueba_type: str) -> dict:
    from app.models import Severity
    return {
        "source_ip": source_alert.get("source_ip"),
        "dest_ip": source_alert.get("dest_ip"),
        "dest_port": source_alert.get("dest_port"),
        "protocol": None,
        "event_time": source_alert.get("event_time") or datetime.now(timezone.utc).isoformat(),
        "severity": Severity.medium.value,
        "title": title,
        "description": description,
        "source": "ueba",
        "external_id": None,
        "mitre_techniques": ["T1078"],  # Valid Accounts
        "raw": {"ueba_type": ueba_type, "rule_id": rule_id},
    }
