"""UPS status API (NUT).

GET  /ups/status        — live UPS status
POST /ups/scan          — snapshot + alert on battery / low charge
GET  /ups/snapshots     — historical UPS measurements
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import UpsSnapshot
from app.security import actor, client_ip
from app.ups.client import get_ups_status

router = APIRouter(prefix="/ups", tags=["ups"])

_LOW_BATTERY_THRESHOLD = float(os.environ.get("UPS_LOW_BATTERY_ALERT", "20.0"))


@router.get("/status")
def status() -> dict:
    try:
        u = get_ups_status()
        return {"name": u.name, "status": u.status,
                "battery_charge": u.battery_charge,
                "battery_runtime": u.battery_runtime,
                "load": u.load, "input_voltage": u.input_voltage,
                "output_voltage": u.output_voltage,
                "on_battery": u.on_battery, "low_battery": u.low_battery}
    except Exception as exc:
        return {"error": str(exc)}


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    try:
        u = get_ups_status()
    except Exception as exc:
        return {"error": str(exc)}

    now = datetime.now(timezone.utc)
    snap = UpsSnapshot(
        name=u.name,
        status=u.status,
        battery_charge=u.battery_charge,
        battery_runtime=u.battery_runtime,
        load=u.load,
        input_voltage=u.input_voltage,
        on_battery=u.on_battery,
        low_battery=u.low_battery,
        captured_at=now,
    )
    session.add(snap)
    alerted = 0

    if u.on_battery:
        ingest_alert(session, {
            "type": "UPS-01",
            "severity": "high",
            "source": "ups",
            "message": f"UPS {u.name} on battery — mains power lost (status: {u.status})",
            "raw": {"name": u.name, "status": u.status,
                    "battery_charge": u.battery_charge, "runtime_s": u.battery_runtime},
        })
        alerted += 1

    if u.battery_charge is not None and u.battery_charge <= _LOW_BATTERY_THRESHOLD:
        ingest_alert(session, {
            "type": "UPS-02",
            "severity": "critical",
            "source": "ups",
            "message": f"UPS {u.name} battery low: {u.battery_charge:.0f}% — {u.battery_runtime}s remaining",
            "raw": {"name": u.name, "battery_charge": u.battery_charge,
                    "runtime_s": u.battery_runtime},
        })
        alerted += 1

    session.commit()
    write_audit(session, "ups.scan", actor(request),
                detail={"status": u.status, "charge": u.battery_charge, "alerted": alerted},
                ip=client_ip(request))
    return {"status": u.status, "battery_charge": u.battery_charge,
            "on_battery": u.on_battery, "alerted": alerted}


@router.get("/snapshots")
def list_snapshots(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(UpsSnapshot).order_by(UpsSnapshot.captured_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "name": r.name, "status": r.status,
             "battery_charge": r.battery_charge, "battery_runtime": r.battery_runtime,
             "load": r.load, "on_battery": r.on_battery, "low_battery": r.low_battery,
             "captured_at": r.captured_at.isoformat() if r.captured_at else None}
            for r in rows]
