"""RouterOS metrics API.

GET  /routeros/resource       — CPU, memory, uptime (live)
GET  /routeros/interfaces     — interface stats (live)
POST /routeros/scan           — snapshot + alert on high CPU / interface errors
GET  /routeros/snapshots      — stored resource snapshots
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import RouterSnapshot
from app.security import actor, client_ip
from app.routeros.client import get_resource, get_interfaces

router = APIRouter(prefix="/routeros", tags=["routeros"])

_CPU_ALERT_THRESHOLD = int(os.environ.get("ROUTEROS_CPU_ALERT", "90"))


@router.get("/resource")
def resource() -> dict:
    try:
        r = get_resource()
        return {"uptime": r.uptime, "cpu_load": r.cpu_load,
                "free_memory": r.free_memory, "total_memory": r.total_memory,
                "version": r.version, "board_name": r.board_name}
    except RuntimeError as exc:
        return {"error": str(exc)}


@router.get("/interfaces")
def interfaces() -> list[dict]:
    try:
        ifaces = get_interfaces()
        return [{"name": i.name, "type": i.type, "running": i.running,
                 "disabled": i.disabled, "rx_byte": i.rx_byte, "tx_byte": i.tx_byte,
                 "rx_error": i.rx_error, "tx_error": i.tx_error,
                 "mac_address": i.mac_address}
                for i in ifaces]
    except RuntimeError as exc:
        return [{"error": str(exc)}]


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    try:
        res = get_resource()
        ifaces = get_interfaces()
    except RuntimeError as exc:
        return {"error": str(exc)}

    now = datetime.now(timezone.utc)
    snap = RouterSnapshot(
        cpu_load=res.cpu_load,
        free_memory=res.free_memory,
        total_memory=res.total_memory,
        uptime=res.uptime,
        version=res.version,
        board_name=res.board_name,
        captured_at=now,
    )
    session.add(snap)
    alerted = 0

    if res.cpu_load >= _CPU_ALERT_THRESHOLD:
        ingest_alert(session, {
            "type": "ROUTEROS-01",
            "severity": "high",
            "source": "routeros",
            "message": f"RouterOS CPU high: {res.cpu_load}% on {res.board_name}",
            "raw": {"cpu_load": res.cpu_load, "board": res.board_name},
        })
        alerted += 1

    for iface in ifaces:
        if iface.rx_error > 0 or iface.tx_error > 0:
            ingest_alert(session, {
                "type": "ROUTEROS-02",
                "severity": "low",
                "source": "routeros",
                "message": f"Interface errors on {iface.name}: rx={iface.rx_error} tx={iface.tx_error}",
                "raw": {"iface": iface.name, "rx_error": iface.rx_error, "tx_error": iface.tx_error},
            })
            alerted += 1

    session.commit()
    write_audit(session, "routeros.scan", actor(request),
                detail={"cpu": res.cpu_load, "alerted": alerted}, ip=client_ip(request))
    return {"cpu_load": res.cpu_load, "interfaces": len(ifaces), "alerted": alerted}


@router.get("/snapshots")
def list_snapshots(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(RouterSnapshot).order_by(RouterSnapshot.captured_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "cpu_load": r.cpu_load, "free_memory": r.free_memory,
             "total_memory": r.total_memory, "uptime": r.uptime,
             "board_name": r.board_name, "version": r.version,
             "captured_at": r.captured_at.isoformat() if r.captured_at else None}
            for r in rows]
