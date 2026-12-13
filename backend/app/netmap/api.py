"""Network device detector API.

GET    /netmap/devices          — list known devices (MAC + IP + label)
POST   /netmap/devices          — register a known device (whitelist)
PUT    /netmap/devices/{id}     — update label/notes
DELETE /netmap/devices/{id}     — remove
POST   /netmap/scan             — read ARP cache / run arp-scan; alert on new MACs
GET    /netmap/events           — list device-seen events
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import KnownDevice, DeviceEvent
from app.scope_store import policy_from_session
from app.security import actor, client_ip
from app.netmap.arp import read_arp_cache, arp_scan

router = APIRouter(prefix="/netmap", tags=["netmap"])


class DevicePayload(BaseModel):
    mac: str
    label: str = ""
    notes: str = ""


class ScanPayload(BaseModel):
    subnet: str | None = None
    iface: str | None = None


@router.get("/devices")
def list_devices(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(KnownDevice).order_by(KnownDevice.mac)).scalars().all()
    return [{"id": r.id, "mac": r.mac, "last_ip": r.last_ip, "label": r.label,
             "notes": r.notes, "first_seen": r.first_seen.isoformat() if r.first_seen else None,
             "last_seen": r.last_seen.isoformat() if r.last_seen else None}
            for r in rows]


@router.post("/devices", status_code=201)
def add_device(payload: DevicePayload, request: Request,
               session: Session = Depends(get_session)) -> dict:
    mac = payload.mac.lower().strip()
    d = KnownDevice(mac=mac, label=payload.label, notes=payload.notes,
                    first_seen=datetime.now(timezone.utc))
    session.add(d)
    session.commit()
    session.refresh(d)
    write_audit(session, "netmap.device.add", actor(request), target=mac, ip=client_ip(request))
    return {"id": d.id, "mac": d.mac}


@router.put("/devices/{dev_id}")
def update_device(dev_id: int, payload: DevicePayload, request: Request,
                  session: Session = Depends(get_session)) -> dict:
    d = session.get(KnownDevice, dev_id)
    if not d:
        raise HTTPException(404)
    d.label = payload.label
    d.notes = payload.notes
    session.commit()
    return {"id": d.id, "mac": d.mac, "label": d.label}


@router.delete("/devices/{dev_id}", status_code=204, response_model=None)
def delete_device(dev_id: int, request: Request,
                  session: Session = Depends(get_session)) -> None:
    d = session.get(KnownDevice, dev_id)
    if not d:
        raise HTTPException(404)
    session.delete(d)
    session.commit()
    write_audit(session, "netmap.device.delete", actor(request), target=str(dev_id),
                ip=client_ip(request))


@router.post("/scan")
def scan(payload: ScanPayload, request: Request,
         session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    if payload.subnet:
        scope = policy_from_session(session)
        scope.check(payload.subnet.split("/")[0])
        entries = arp_scan(payload.subnet, iface=payload.iface)
    else:
        entries = read_arp_cache()

    known = {d.mac: d for d in
             session.execute(select(KnownDevice)).scalars().all()}
    now = datetime.now(timezone.utc)
    new_count = 0

    for entry in entries:
        mac = entry.mac.lower()
        event = DeviceEvent(mac=mac, ip=entry.ip, iface=entry.iface, seen_at=now)
        session.add(event)
        if mac in known:
            known[mac].last_ip = entry.ip
            known[mac].last_seen = now
        else:
            d = KnownDevice(mac=mac, last_ip=entry.ip, label="", notes="",
                            first_seen=now, last_seen=now)
            session.add(d)
            ingest_alert(session, {
                "type": "NETMAP-01",
                "severity": "medium",
                "source": "netmap",
                "message": f"New device detected: {mac} at {entry.ip} on {entry.iface}",
                "raw": {"mac": mac, "ip": entry.ip, "iface": entry.iface},
            })
            new_count += 1

    session.commit()
    write_audit(session, "netmap.scan", actor(request),
                detail={"found": len(entries), "new": new_count}, ip=client_ip(request))
    return {"devices_found": len(entries), "new_devices": new_count}


@router.get("/events")
def list_events(limit: int = 500, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(DeviceEvent).order_by(DeviceEvent.seen_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "mac": r.mac, "ip": r.ip, "iface": r.iface,
             "seen_at": r.seen_at.isoformat() if r.seen_at else None}
            for r in rows]
