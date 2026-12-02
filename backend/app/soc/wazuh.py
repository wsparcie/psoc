"""Wazuh alert parsing and optional read-only API fetch.

The fetch path is manual only (it is never used by the unit tests); it uses a
read-only Wazuh API user from the environment.
"""

import base64
import json
import urllib.request

from app.soc.alerts import parse_time, severity_from_level


def parse_wazuh(alert: dict) -> dict:
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}
    mitre = (rule.get("mitre") or {}).get("id") or []
    if not isinstance(mitre, list):
        mitre = [mitre]
    external_id = alert.get("id") or alert.get("fingerprint")
    return {
        "source": "wazuh",
        "external_id": str(external_id) if external_id is not None else "",
        "rule_id": str(rule.get("id")) if rule.get("id") is not None else None,
        "title": str(rule.get("description") or "Wazuh alert"),
        "description": str(rule.get("description") or ""),
        "severity": severity_from_level(rule.get("level")),
        "host": agent.get("name"),
        "source_ip": data.get("srcip") or agent.get("ip"),
        "dest_ip": data.get("dstip"),
        "mitre": [str(item) for item in mitre],
        "event_time": parse_time(alert.get("timestamp")),
    }


def _token(base_url: str, user: str, password: str) -> str:
    credentials = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/security/user/authenticate",
        method="POST",
        headers={"Authorization": f"Basic {credentials}"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.loads(response.read())
    return payload["data"]["token"]


def fetch_alerts(
    base_url: str, user: str, password: str, limit: int = 100
) -> list[dict]:
    """Fetch recent alerts with a read-only user. Manual use only."""
    token = _token(base_url, user, password)
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/alerts?limit={limit}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.loads(response.read())
    return [parse_wazuh(item) for item in payload.get("data", {}).get("affected_items", [])]
