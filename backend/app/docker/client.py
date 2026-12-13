"""Docker socket client for container health monitoring.

Communicates with Docker daemon via Unix socket (default: /var/run/docker.sock)
or DOCKER_HOST env var.  Uses httpx with a unix socket transport.

Returns list[ContainerStatus] dataclasses.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass
class ContainerStatus:
    id: str
    name: str
    image: str
    state: str        # running, exited, paused, dead, etc.
    health: str       # healthy, unhealthy, starting, none
    status: str       # human readable status string
    restart_count: int
    cpu_percent: float | None
    mem_usage_mb: float | None
    mem_limit_mb: float | None


def _socket_url() -> str:
    host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    return host


def _transport():
    import httpx
    host = _socket_url()
    if host.startswith("unix://"):
        path = host[len("unix://"):]
        return httpx.HTTPTransport(uds=path)
    return None


def list_containers(all_containers: bool = True) -> list[ContainerStatus]:
    import httpx
    transport = _transport()
    base = "http://docker" if transport else _socket_url()
    params = {"all": "true"} if all_containers else {}
    try:
        with httpx.Client(transport=transport, base_url=base, timeout=10) as client:
            resp = client.get("/containers/json", params=params)
            resp.raise_for_status()
            containers: list[Any] = resp.json()
    except Exception as exc:
        raise RuntimeError(f"Docker API error: {exc}")

    result = []
    for c in containers:
        name = (c.get("Names") or ["unknown"])[0].lstrip("/")
        health_status = (c.get("Status") or "")
        health = "none"
        if "healthy" in health_status:
            health = "healthy"
        elif "unhealthy" in health_status:
            health = "unhealthy"
        elif "starting" in health_status:
            health = "starting"
        result.append(ContainerStatus(
            id=c.get("Id", "")[:12],
            name=name,
            image=c.get("Image", ""),
            state=c.get("State", "unknown"),
            health=health,
            status=c.get("Status", ""),
            restart_count=0,
            cpu_percent=None,
            mem_usage_mb=None,
            mem_limit_mb=None,
        ))
    return result


def get_container_stats(container_id: str) -> dict:
    """Get CPU/mem stats for a single container (one-shot, no stream)."""
    import httpx
    transport = _transport()
    base = "http://docker" if transport else _socket_url()
    try:
        with httpx.Client(transport=transport, base_url=base, timeout=10) as client:
            resp = client.get(f"/containers/{container_id}/stats", params={"stream": "false"})
            resp.raise_for_status()
            return resp.json()
    except Exception:
        return {}
