"""Suricata EVE JSON alert parsing.

Only ``event_type == "alert"`` records become alerts; flow/stats/dns events are
ignored. Ingestion accepts parsed EVE objects, so callers can stream eve.json.
"""

from app.models import Severity
from app.soc.alerts import parse_time


def severity_from_suricata(value) -> Severity:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return Severity.info
    if value <= 1:
        return Severity.high
    if value == 2:
        return Severity.medium
    if value == 3:
        return Severity.low
    return Severity.info


def parse_suricata(record: dict) -> dict | None:
    if record.get("event_type") != "alert":
        return None

    alert = record.get("alert") or {}
    signature = str(alert.get("signature") or "Suricata alert")
    timestamp = record.get("timestamp")
    community = record.get("community_id")
    external_id = (
        str(community)
        if community
        else f"{record.get('flow_id', '')}:{timestamp}:{alert.get('signature_id', '')}"
    )

    metadata = alert.get("metadata") or record.get("metadata") or {}
    mitre = metadata.get("mitre_technique_id") or []
    if isinstance(mitre, str):
        mitre = [mitre]

    vlan = record.get("vlan")
    vlan_id = int(vlan[0]) if isinstance(vlan, list) and vlan else None

    return {
        "source": "suricata",
        "external_id": external_id,
        "rule_id": str(alert.get("signature_id"))
        if alert.get("signature_id") is not None
        else None,
        "title": signature,
        "description": str(alert.get("category") or ""),
        "severity": severity_from_suricata(alert.get("severity")),
        "host": record.get("dest_ip"),
        "source_ip": record.get("src_ip"),
        "dest_ip": record.get("dest_ip"),
        "mitre": [str(item) for item in mitre],
        "event_time": parse_time(timestamp),
        "vlan_id": vlan_id,
    }
