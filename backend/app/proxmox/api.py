"""Proxmox VM/CT status API.

GET  /proxmox/vms         — live list of VMs and containers
POST /proxmox/scan        — refresh snapshot; alert on stopped VMs
GET  /proxmox/snapshots   — stored VM snapshots
GET  /proxmox/summary     — counts by status
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import ProxmoxSnapshot
from app.security import actor, client_ip
from app.proxmox.client import list_vms

router = APIRouter(prefix="/proxmox", tags=["proxmox"])


@router.get("/vms")
def get_vms() -> list[dict]:
    try:
        vms = list_vms()
        return [{"vmid": v.vmid, "name": v.name, "node": v.node,
                 "type": v.vm_type, "status": v.status,
                 "cpu": v.cpu, "mem_mb": v.mem_mb, "maxmem_mb": v.maxmem_mb,
                 "uptime_s": v.uptime_s}
                for v in vms]
    except RuntimeError as exc:
        return [{"error": str(exc)}]


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    try:
        vms = list_vms()
    except RuntimeError as exc:
        return {"error": str(exc)}

    now = datetime.now(timezone.utc)
    alerted = 0
    for v in vms:
        snap = ProxmoxSnapshot(
            vmid=v.vmid, name=v.name, node=v.node, vm_type=v.vm_type,
            status=v.status, cpu=v.cpu, mem_mb=v.mem_mb,
            maxmem_mb=v.maxmem_mb, uptime_s=v.uptime_s, captured_at=now,
        )
        session.add(snap)
        if v.status not in ("running", "paused"):
            ingest_alert(session, {
                "type": "PROXMOX-01",
                "severity": "medium",
                "source": "proxmox",
                "message": f"VM/CT {v.name} (vmid={v.vmid}) on {v.node} is {v.status}",
                "raw": {"vmid": v.vmid, "name": v.name, "node": v.node, "status": v.status},
            })
            alerted += 1

    session.commit()
    write_audit(session, "proxmox.scan", actor(request),
                detail={"vms": len(vms), "alerted": alerted}, ip=client_ip(request))
    return {"vms": len(vms), "alerted": alerted}


@router.get("/snapshots")
def list_snapshots(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(ProxmoxSnapshot).order_by(ProxmoxSnapshot.captured_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "vmid": r.vmid, "name": r.name, "node": r.node,
             "type": r.vm_type, "status": r.status, "cpu": r.cpu,
             "mem_mb": r.mem_mb, "uptime_s": r.uptime_s,
             "captured_at": r.captured_at.isoformat() if r.captured_at else None}
            for r in rows]


@router.get("/summary")
def summary() -> dict:
    try:
        vms = list_vms()
        states: dict[str, int] = {}
        for v in vms:
            states[v.status] = states.get(v.status, 0) + 1
        return {"total": len(vms), "by_status": states}
    except RuntimeError as exc:
        return {"error": str(exc)}
