"""Alert investigation agent: automated triage with enrichment context.

Produces a structured investigation report (a draft for human review) that
explains what triggered the alert, identifies the device when possible, and
recommends an action. The LLM never sees raw secrets or credentials.
"""

import json

from sqlalchemy.orm import Session

from app.models import Alert
from app.soc.enrichment import enrich_alert_from_env

SYSTEM = (
    "You are a SOC analyst. Reply with strict JSON only, using exactly these keys: "
    "summary, device, traffic_classification, evidence, recommended_action. "
    "traffic_classification must be one of: benign, suspicious, confirmed_threat, unknown. "
    "recommended_action must be one of: close, monitor, isolate, escalate. "
    "Be concrete and brief. Never include credentials, secrets or instructions to attack anything."
)


def _parse(content: str) -> dict:
    text = content.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            return data
    return {
        "summary": text or None,
        "device": None,
        "traffic_classification": "unknown",
        "evidence": [],
        "recommended_action": "monitor",
    }


def investigate_alert(session: Session, alert: Alert, client) -> dict:
    """Enrich the alert, then ask the LLM for an investigation report.

    Returns the investigation dict and stores it on alert.investigation.
    Does not commit — caller owns the transaction.
    """
    # Enrich first so the LLM has device context
    if alert.enrichment is None:
        enrich_alert_from_env(session, alert)

    enrichment_summary = {
        "source_ip": alert.source_ip,
        "dest_ip": alert.dest_ip,
        "vlan_id": alert.vlan_id,
        "mac_address": alert.mac_address,
        "mac_vendor": alert.mac_vendor,
        "device_hostname": alert.device_hostname,
        "device_ip": alert.device_ip,
        "subnet_known": alert.subnet_known,
        "classification": alert.classification,
        "zeek_flows_count": len((alert.enrichment or {}).get("zeek_flows") or []),
        "zeek_dns_count": len((alert.enrichment or {}).get("zeek_dns") or []),
        "colocated_device_ip": (alert.enrichment or {}).get("colocated_device_ip"),
    }

    messages = [
        {"role": "system", "content": SYSTEM},
        {
            "role": "user",
            "content": (
                f"Alert title: {alert.title}\n"
                f"Severity: {alert.severity.value}\n"
                f"Source: {alert.source}\n"
                f"Rule ID: {alert.rule_id or 'none'}\n"
                f"Event time: {alert.event_time}\n"
                f"MITRE: {', '.join(alert.mitre or []) or 'none'}\n"
                f"Enrichment: {json.dumps(enrichment_summary)}\n"
                f"Zeek DNS records: {json.dumps((alert.enrichment or {}).get('zeek_dns') or [])}\n"
            ),
        },
    ]

    response = client.complete("investigation", messages, max_output_tokens=512)
    investigation = _parse(response.content)
    investigation["model"] = response.model
    alert.investigation = investigation
    return investigation
