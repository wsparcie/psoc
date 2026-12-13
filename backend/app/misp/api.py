"""MISP integration API.

GET  /misp/events               — pull recent events from MISP
GET  /misp/iocs                 — pull IOC attributes from MISP
POST /misp/push/finding/{id}    — push a finding as a MISP event
POST /misp/push/alert/{id}      — push an alert IOC to MISP
POST /misp/sync                 — pull MISP IOCs and ingest as alerts
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert, Finding
from app.security import actor, client_ip

router = APIRouter(prefix="/misp", tags=["misp"])

_IOC_TYPES = ["ip-src", "ip-dst", "domain", "url", "md5", "sha256", "hostname"]


def _misp_client():
    from app.misp.client import MISPClient
    return MISPClient.from_env()


@router.get("/events")
def list_misp_events(limit: int = 50) -> list[dict]:
    return _misp_client().pull_events(limit=limit)


@router.get("/iocs")
def list_misp_iocs(types: str | None = None) -> list[dict]:
    type_list = types.split(",") if types else _IOC_TYPES
    attrs = _misp_client().pull_attributes(type_list=type_list)
    return [
        {
            "uuid": a.get("uuid"),
            "type": a.get("type"),
            "value": a.get("value"),
            "category": a.get("category"),
            "comment": a.get("comment"),
            "event_id": a.get("event_id"),
        }
        for a in attrs
    ]


@router.post("/push/finding/{finding_id}")
def push_finding(
    finding_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    finding = session.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, detail="finding not found")
    event = {
        "Event": {
            "info": f"soc-center finding: {finding.title}",
            "distribution": 0,  # org only
            "threat_level_id": {"critical": 1, "high": 2, "medium": 3, "low": 4}.get(
                finding.severity.value if finding.severity else "medium", 3
            ),
            "analysis": 1,  # ongoing
            "date": (finding.created_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d"),
            "Attribute": [
                {
                    "type": "text",
                    "category": "External analysis",
                    "value": finding.description or finding.title or "",
                    "comment": "Exported from soc-center",
                }
            ],
        }
    }
    client = _misp_client()
    uuid = client.push_event(event)
    write_audit(session, "misp.push.finding", actor(request), target=str(finding_id),
                detail={"misp_uuid": uuid}, ip=client_ip(request))
    return {"misp_uuid": uuid}


@router.post("/push/alert/{alert_id}")
def push_alert(
    alert_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    alert = session.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, detail="alert not found")
    client = _misp_client()
    # Create a minimal event and add the IP as an attribute
    event = {
        "Event": {
            "info": f"soc-center alert: {alert.title}",
            "distribution": 0,
            "threat_level_id": 2,
            "analysis": 0,
            "date": (alert.event_time or datetime.now(timezone.utc)).strftime("%Y-%m-%d"),
        }
    }
    uuid = client.push_event(event)
    if alert.source_ip:
        client.push_attribute(uuid, {"type": "ip-src", "category": "Network activity",
                                      "value": alert.source_ip, "to_ids": True})
    write_audit(session, "misp.push.alert", actor(request), target=str(alert_id),
                detail={"misp_uuid": uuid}, ip=client_ip(request))
    return {"misp_uuid": uuid}


@router.post("/sync")
def sync_iocs(
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    """Pull MISP IOCs and create alerts for IP-type indicators."""
    from app.soc.alerts import ingest as alert_ingest
    from app.models import Severity
    attrs = _misp_client().pull_attributes(type_list=["ip-src", "ip-dst", "domain"])
    records = []
    for a in attrs:
        ioc_type = a.get("type", "")
        value = a.get("value", "")
        if not value:
            continue
        rec: dict = {
            "source": "misp",
            "severity": Severity.medium.value,
            "title": f"MISP IOC ({ioc_type}): {value}",
            "external_id": f"misp:{a.get('uuid', value)}",
            "raw": {"misp_type": ioc_type, "misp_value": value,
                    "misp_comment": a.get("comment"), "event_id": a.get("event_id")},
        }
        if ioc_type == "ip-src":
            rec["source_ip"] = value
        elif ioc_type == "ip-dst":
            rec["dest_ip"] = value
        records.append(rec)
    ingested = alert_ingest(session, records) if records else 0
    write_audit(session, "misp.sync", actor(request),
                detail={"iocs": len(attrs), "ingested": ingested}, ip=client_ip(request))
    return {"iocs_pulled": len(attrs), "alerts_ingested": ingested}
