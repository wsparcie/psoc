"""Alert ingestion and listing API."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi import status as http_status
from datetime import datetime

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import Alert, DetectionTest, Severity
from app.security import actor, client_ip
from app.soc.alerts import ingest
from app.soc.detections import ApprovalRequired, UnsafeTest, run_detection
from app.soc.risk import risk_scores
from app.soc.suricata import parse_suricata
from app.soc.wazuh import parse_wazuh
from app.soc.syslog_parser import parse_syslog
from app.soc.winevt_parser import parse_winlog_xml
from app.soc.cef_parser import parse_cef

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
        "vlan_id": alert.vlan_id,
        "mac_address": alert.mac_address,
        "mac_vendor": alert.mac_vendor,
        "device_hostname": alert.device_hostname,
        "device_ip": alert.device_ip,
        "subnet_known": alert.subnet_known,
        "classification": alert.classification,
        "enrichment": alert.enrichment,
        "investigation": alert.investigation,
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


class SyslogIngestIn(BaseModel):
    lines: list[str]


class WinlogIngestIn(BaseModel):
    records: list[str]  # each item is a raw XML string


class CefIngestIn(BaseModel):
    lines: list[str]


@router.post("/ingest/syslog")
def ingest_syslog(
    payload: SyslogIngestIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    records = [parse_syslog(line) for line in payload.lines]
    records = [r for r in records if r is not None]
    count = ingest(session, records)
    write_audit(session, "alerts.ingest.syslog", actor(request),
                detail={"count": count}, ip=client_ip(request))
    session.commit()
    return {"ingested": count}


@router.post("/ingest/winlog")
def ingest_winlog(
    payload: WinlogIngestIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    records = [parse_winlog_xml(xml) for xml in payload.records]
    records = [r for r in records if r is not None]
    count = ingest(session, records)
    write_audit(session, "alerts.ingest.winlog", actor(request),
                detail={"count": count}, ip=client_ip(request))
    session.commit()
    return {"ingested": count}


@router.post("/ingest/cef")
def ingest_cef(
    payload: CefIngestIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    records = [parse_cef(line) for line in payload.lines]
    records = [r for r in records if r is not None]
    count = ingest(session, records)
    write_audit(session, "alerts.ingest.cef", actor(request),
                detail={"count": count}, ip=client_ip(request))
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


@router.post("/{alert_id}/investigate")
def investigate(
    alert_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    from app.agents.investigation import investigate_alert
    from app.llm.client import LLMClient

    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert not found")
    client = LLMClient.from_env()
    try:
        result = investigate_alert(session, alert, client)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    session.commit()
    write_audit(
        session,
        "alerts.investigate",
        actor(request),
        detail={"alert_id": alert_id},
        ip=client_ip(request),
    )
    session.commit()
    return {"alert_id": alert_id, "investigation": result}


risk_router = APIRouter(prefix="/risk", tags=["soc"])


@risk_router.get("")
def get_risk(session: Session = Depends(get_session)) -> list[dict]:
    return risk_scores(session)


detection_router = APIRouter(prefix="/detections", tags=["soc"])


class DetectionIn(BaseModel):
    name: str
    technique_id: str
    description: str | None = None
    safe: bool = True


class DetectionRunIn(BaseModel):
    approved: bool = False
    since: datetime | None = None
    window_seconds: int = 3600


def _detection_dict(test: DetectionTest) -> dict:
    last = test.runs[-1] if test.runs else None
    return {
        "id": test.id,
        "name": test.name,
        "technique_id": test.technique_id,
        "description": test.description,
        "safe": test.safe,
        "last_run": {
            "detected": last.detected,
            "ran_at": last.ran_at.isoformat() if last.ran_at else None,
            "approved_by": last.approved_by,
        }
        if last
        else None,
    }


@detection_router.get("")
def list_detections(session: Session = Depends(get_session)) -> list[dict]:
    tests = (
        session.execute(select(DetectionTest).order_by(DetectionTest.id))
        .scalars()
        .all()
    )
    return [_detection_dict(test) for test in tests]


@detection_router.post("", status_code=http_status.HTTP_201_CREATED)
def create_detection(
    payload: DetectionIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    test = DetectionTest(
        name=payload.name,
        technique_id=payload.technique_id,
        description=payload.description,
        safe=payload.safe,
    )
    session.add(test)
    write_audit(
        session,
        "detection.create",
        actor(request),
        detail={"technique_id": payload.technique_id, "safe": payload.safe},
        ip=client_ip(request),
    )
    session.commit()
    session.refresh(test)
    return _detection_dict(test)


@detection_router.post("/{test_id}/run")
def run_detection_endpoint(
    test_id: int,
    payload: DetectionRunIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    test = session.get(DetectionTest, test_id)
    if test is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="not found"
        )
    try:
        run = run_detection(
            session,
            test,
            approved=payload.approved,
            approved_by=actor(request),
            since=payload.since,
            window_seconds=payload.window_seconds,
        )
    except UnsafeTest as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except ApprovalRequired as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    write_audit(
        session,
        "detection.run",
        actor(request),
        detail={
            "test_id": test.id,
            "technique_id": test.technique_id,
            "detected": run.detected,
        },
        ip=client_ip(request),
    )
    session.commit()
    return {
        "id": run.id,
        "test_id": test.id,
        "technique_id": test.technique_id,
        "detected": run.detected,
        "alert_id": run.alert_id,
        "ran_at": run.ran_at.isoformat() if run.ran_at else None,
    }


@detection_router.get("/regression")
def get_regression_report(
    window_days: int = 30,
    session: Session = Depends(get_session),
) -> dict:
    """Return a regression report covering detections in the last window_days."""
    from app.soc.regression import build_regression_report, report_to_dict
    report = build_regression_report(session, window_days=window_days)
    return report_to_dict(report)
