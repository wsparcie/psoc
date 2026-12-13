"""Shared alert normalization and idempotent ingestion."""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Asset, Severity, utcnow


def severity_from_level(level) -> Severity:
    try:
        level = int(level)
    except (TypeError, ValueError):
        return Severity.info
    if level >= 12:
        return Severity.critical
    if level >= 8:
        return Severity.high
    if level >= 4:
        return Severity.medium
    if level >= 1:
        return Severity.low
    return Severity.info


def parse_time(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def upsert_alert(
    session: Session,
    *,
    source: str,
    external_id: str,
    title: str,
    severity: Severity,
    rule_id: str | None = None,
    description: str | None = None,
    host: str | None = None,
    source_ip: str | None = None,
    dest_ip: str | None = None,
    mitre: list | None = None,
    event_time: datetime | None = None,
) -> tuple[Alert, bool]:
    existing = session.execute(
        select(Alert).where(
            Alert.source == source, Alert.external_id == external_id
        )
    ).scalar_one_or_none()

    if existing is None:
        alert = Alert(
            source=source,
            external_id=external_id,
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            host=host,
            source_ip=source_ip,
            dest_ip=dest_ip,
            mitre=mitre or [],
            event_time=event_time,
        )
        session.add(alert)
        return alert, True

    existing.rule_id = rule_id
    existing.title = title
    existing.description = description
    existing.severity = severity
    existing.host = host
    existing.source_ip = source_ip
    existing.dest_ip = dest_ip
    existing.mitre = mitre or []
    existing.event_time = event_time
    existing.ingested_at = utcnow()
    return existing, False


def correlate_alert(session: Session, alert: Alert) -> Asset | None:
    """Attach an alert to a known asset by host/ip when possible."""
    for candidate in (alert.host, alert.dest_ip, alert.source_ip):
        if not candidate:
            continue
        asset = session.execute(
            select(Asset).where(Asset.value == candidate)
        ).scalar_one_or_none()
        if asset is not None:
            alert.asset_id = asset.id
            return asset
    return None


def ingest(
    session: Session,
    records: list[dict],
    *,
    enrich: bool = True,
) -> int:
    from app.soc.enrichment import enrich_alert_from_env

def ingest(session: Session, records: list[dict]) -> int:
    from app.soc.exceptions import apply_exceptions
    from app.soar.engine import evaluate_playbooks
    from app.ueba.engine import evaluate_and_ingest
    count = 0
    ueba_records: list[dict] = []
    for record in records:
        vlan_id = record.pop("vlan_id", None)
        alert, _created = upsert_alert(session, **record)
        if vlan_id is not None:
            alert.vlan_id = vlan_id
        apply_exceptions(session, alert, record)
        correlate_alert(session, alert)
        if enrich and _created:
            enrich_alert_from_env(session, alert)
        evaluate_playbooks(session, alert)
        count += 1
        if record.get("source") != "ueba":
            ueba_records.append(record)
    if ueba_records:
        evaluate_and_ingest(session, ueba_records)
    session.commit()
    return count
