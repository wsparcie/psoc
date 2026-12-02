"""Alert ingestion and listing API."""

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert, Severity
from app.security import actor, client_ip
from app.soc.alerts import ingest
from app.soc.risk import risk_scores
from app.soc.suricata import parse_suricata
from app.soc.wazuh import parse_wazuh

router = APIRouter(prefix="/alerts", tags=["soc"])


class IngestIn(BaseModel):
    alerts: list[dict]


def _alert_dict(alert: Alert) -> dict:
    return {
        "id": alert.id,
        "source": alert.source,
        "external_id": alert.external_id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity.value,
        "host": alert.host,
        "source_ip": alert.source_ip,
        "dest_ip": alert.dest_ip,
        "mitre": alert.mitre or [],
        "asset_id": alert.asset_id,
        "event_time": alert.event_time.isoformat() if alert.event_time else None,
        "ingested_at": alert.ingested_at.isoformat() if alert.ingested_at else None,
    }


@router.post("/ingest/wazuh")
def ingest_wazuh(
    payload: IngestIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    records = [parse_wazuh(alert) for alert in payload.alerts]
    records = [record for record in records if record["external_id"]]
    count = ingest(session, records)
    write_audit(
        session,
        "alerts.ingest.wazuh",
        actor(request),
        detail={"count": count},
        ip=client_ip(request),
    )
    session.commit()
    return {"ingested": count}


@router.post("/ingest/suricata")
def ingest_suricata(
    payload: IngestIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    records = [
        record
        for record in (parse_suricata(item) for item in payload.alerts)
        if record is not None and record["external_id"]
    ]
    count = ingest(session, records)
    write_audit(
        session,
        "alerts.ingest.suricata",
        actor(request),
        detail={"count": count},
        ip=client_ip(request),
    )
    session.commit()
    return {"ingested": count}


@router.get("")
def list_alerts(
    source: str | None = None,
    severity: Severity | None = None,
    host: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[dict]:
    statement = select(Alert)
    if source is not None:
        statement = statement.where(Alert.source == source)
    if severity is not None:
        statement = statement.where(Alert.severity == severity)
    if host is not None:
        statement = statement.where(Alert.host == host)
    statement = statement.order_by(Alert.id.desc()).limit(limit)
    return [_alert_dict(alert) for alert in session.execute(statement).scalars().all()]


risk_router = APIRouter(prefix="/risk", tags=["soc"])


@risk_router.get("")
def get_risk(session: Session = Depends(get_session)) -> list[dict]:
    return risk_scores(session)
