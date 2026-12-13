"""Netflow / IPFIX ingestion and query API.

POST /netflow/ingest/json    — ingest nfdump/softflowd JSON flows
POST /netflow/ingest/v5      — ingest raw NetFlow v5 UDP payload (base64)
GET  /netflow/flows          — query stored flow records
POST /netflow/analyze        — run beaconing / lateral movement analysis
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import NetflowRecord
from app.netflow.parser import parse_json_flows, parse_netflow_v5, detect_beaconing
from app.soc.alerts import ingest as alert_ingest
from app.models import Severity

router = APIRouter(prefix="/netflow", tags=["netflow"])


def _flow_dict(r: NetflowRecord) -> dict:
    return {
        "id": r.id,
        "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "src_port": r.src_port, "dst_port": r.dst_port,
        "protocol": r.protocol,
        "bytes": r.bytes, "packets": r.packets,
        "start_time": r.start_time.isoformat() if r.start_time else None,
        "end_time": r.end_time.isoformat() if r.end_time else None,
        "duration_ms": r.duration_ms,
        "flags": r.flags, "tos": r.tos,
    }


def _store_flows(session: Session, flows: list[dict]) -> int:
    count = 0
    for f in flows:
        def _dt(v):
            if not v:
                return None
            try:
                return datetime.fromisoformat(v)
            except ValueError:
                return None
        r = NetflowRecord(
            src_ip=f.get("src_ip"),
            dst_ip=f.get("dst_ip"),
            src_port=f.get("src_port"),
            dst_port=f.get("dst_port"),
            protocol=f.get("protocol"),
            bytes=f.get("bytes") or 0,
            packets=f.get("packets") or 0,
            start_time=_dt(f.get("start_time")),
            end_time=_dt(f.get("end_time")),
            duration_ms=f.get("duration_ms"),
            flags=f.get("flags"),
            tos=f.get("tos"),
        )
        session.add(r)
        count += 1
    session.commit()
    return count


class JsonIngestPayload(BaseModel):
    flows: str  # raw JSON text from nfdump/softflowd


class V5IngestPayload(BaseModel):
    payload_b64: str  # base64-encoded raw UDP payload


class AnalyzePayload(BaseModel):
    hours: int = 1  # look back N hours
    min_flows: int = 10


@router.post("/ingest/json")
def ingest_json(
    payload: JsonIngestPayload,
    session: Session = Depends(get_session),
) -> dict:
    flows = parse_json_flows(payload.flows)
    count = _store_flows(session, flows)
    return {"stored": count}


@router.post("/ingest/v5")
def ingest_v5(
    payload: V5IngestPayload,
    session: Session = Depends(get_session),
) -> dict:
    try:
        raw = base64.b64decode(payload.payload_b64)
    except Exception:
        raise HTTPException(422, detail="invalid base64")
    flows = parse_netflow_v5(raw)
    count = _store_flows(session, flows)
    return {"stored": count}


@router.get("/flows")
def list_flows(
    src_ip: str | None = None,
    dst_ip: str | None = None,
    limit: int = 500,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(NetflowRecord).order_by(NetflowRecord.start_time.desc()).limit(limit)
    if src_ip:
        q = q.where(NetflowRecord.src_ip == src_ip)
    if dst_ip:
        q = q.where(NetflowRecord.dst_ip == dst_ip)
    rows = session.execute(q).scalars().all()
    return [_flow_dict(r) for r in rows]


@router.post("/analyze")
def analyze_flows(
    payload: AnalyzePayload,
    session: Session = Depends(get_session),
) -> dict:
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc) - timedelta(hours=payload.hours)
    rows = session.execute(
        select(NetflowRecord).where(
            NetflowRecord.start_time >= cutoff
        ).limit(50000)
    ).scalars().all()
    flows = [_flow_dict(r) for r in rows]
    beacons = detect_beaconing(flows, min_flows=payload.min_flows)
    # Ingest beacon alerts
    if beacons:
        records = [
            {
                "source": "netflow",
                "source_ip": b["src_ip"],
                "dest_ip": b["dst_ip"],
                "severity": Severity.high.value,
                "title": b["title"],
                "external_id": f"netflow:beacon:{b['src_ip']}:{b['dst_ip']}",
                "raw": b,
            }
            for b in beacons
        ]
        alert_ingest(session, records)
    return {"flows_analyzed": len(flows), "beacons_detected": len(beacons), "beacons": beacons}
