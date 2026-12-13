"""UEBA engine: evaluate incoming alerts against profiles, ingest anomalies.

Called from app.soc.alerts.ingest() after each batch. Non-UEBA alerts only.
Anomaly alerts are injected back via upsert_alert (source="ueba") to avoid
re-triggering UEBA evaluation (source check in ingest).
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import UEBAProfile
from app.soc.alerts import upsert_alert
from app.ueba.profile import build_profile, evaluate


def _get_or_build_profile(session: Session, subject_key: str) -> dict:
    p = session.execute(
        select(UEBAProfile).where(UEBAProfile.subject_key == subject_key)
    ).scalar_one_or_none()
    return (p.profile or {}) if p else {}


def _update_profile(session: Session, subject_key: str, new_event: dict) -> None:
    p = session.execute(
        select(UEBAProfile).where(UEBAProfile.subject_key == subject_key)
    ).scalar_one_or_none()
    existing_events: list[dict] = []
    if p and p.profile:
        # Reconstruct minimal events list from profile counters — not full replay,
        # just append new event and rebuild with synthetic history marker
        existing_events = [{"_profile": p.profile}]
    # For profile update we use the incremental path:
    # just touch the profile to include the new event IP/hour
    if p is None:
        profile_data = build_profile([new_event])
        session.add(UEBAProfile(
            subject_key=subject_key,
            profile=profile_data,
            updated_at=datetime.now(timezone.utc),
        ))
    else:
        old = p.profile or {}
        # Incremental update — merge new observation into existing profile
        source_ips = set(old.get("source_ips") or [])
        countries = set(old.get("countries") or [])
        hour_counts = list(old.get("hour_counts") or [0] * 24)
        event_count = old.get("event_count", 0) + 1

        ip = new_event.get("source_ip")
        if ip:
            source_ips.add(ip)
            from app.ueba.profile import _geoip_country
            cc = _geoip_country(ip)
            if cc:
                countries.add(cc)
        ts = new_event.get("event_time")
        if ts:
            try:
                dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                hour_counts[dt.hour] = hour_counts[dt.hour] + 1
            except (ValueError, IndexError):
                pass

        p.profile = {
            "source_ips": sorted(source_ips),
            "countries": sorted(countries),
            "hour_counts": hour_counts,
            "event_count": event_count,
        }
        p.updated_at = datetime.now(timezone.utc)


def evaluate_and_ingest(session: Session, records: list[dict]) -> None:
    """Evaluate records against UEBA profiles; ingest any anomaly alerts."""
    for record in records:
        subject = record.get("host") or record.get("source_ip")
        if not subject:
            continue
        profile = _get_or_build_profile(session, subject)
        anomalies = evaluate(record, profile)
        for anomaly in anomalies:
            upsert_alert(session, **anomaly)
        # Update the profile incrementally
        _update_profile(session, subject, record)
