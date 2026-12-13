"""Docker container health API.

GET  /docker/containers       — list all containers with state/health
POST /docker/scan             — refresh snapshot; alert on unhealthy/exited
GET  /docker/snapshots        — stored container snapshots
GET  /docker/summary          — counts by state
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import DockerSnapshot
from app.security import actor, client_ip
from app.docker.client import list_containers

router = APIRouter(prefix="/docker", tags=["docker"])


@router.get("/containers")
def get_containers() -> list[dict]:
    """Live list from Docker socket."""
    try:
        containers = list_containers()
        return [{"id": c.id, "name": c.name, "image": c.image,
                 "state": c.state, "health": c.health, "status": c.status}
                for c in containers]
    except RuntimeError as exc:
        return [{"error": str(exc)}]


@router.post("/scan")
def scan(request: Request, session: Session = Depends(get_session)) -> dict:
    from app.soc.alerts import ingest as ingest_alert
    try:
        containers = list_containers()
    except RuntimeError as exc:
        return {"error": str(exc)}

    now = datetime.now(timezone.utc)
    alerted = 0
    for c in containers:
        snap = DockerSnapshot(
            container_id=c.id,
            name=c.name,
            image=c.image,
            state=c.state,
            health=c.health,
            status=c.status,
            captured_at=now,
        )
        session.add(snap)
        if c.state == "exited" or c.health == "unhealthy":
            ingest_alert(session, {
                "type": "DOCKER-01",
                "severity": "medium",
                "source": "docker",
                "message": f"Container {c.name} is {c.state}/{c.health}: {c.status}",
                "raw": {"id": c.id, "name": c.name, "state": c.state, "health": c.health},
            })
            alerted += 1

    session.commit()
    write_audit(session, "docker.scan", actor(request),
                detail={"containers": len(containers), "alerted": alerted},
                ip=client_ip(request))
    return {"containers": len(containers), "alerted": alerted}


@router.get("/snapshots")
def list_snapshots(limit: int = 200, session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(
        select(DockerSnapshot).order_by(DockerSnapshot.captured_at.desc()).limit(limit)
    ).scalars().all()
    return [{"id": r.id, "container_id": r.container_id, "name": r.name,
             "image": r.image, "state": r.state, "health": r.health, "status": r.status,
             "captured_at": r.captured_at.isoformat() if r.captured_at else None}
            for r in rows]


@router.get("/summary")
def summary(session: Session = Depends(get_session)) -> dict:
    try:
        containers = list_containers()
        states: dict[str, int] = {}
        for c in containers:
            states[c.state] = states.get(c.state, 0) + 1
        return {"total": len(containers), "by_state": states,
                "unhealthy": sum(1 for c in containers if c.health == "unhealthy")}
    except RuntimeError as exc:
        return {"error": str(exc)}
