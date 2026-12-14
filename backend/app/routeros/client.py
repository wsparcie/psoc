"""MikroTik RouterOS REST API client.

Uses the RouterOS REST API (RouterOS 7.1+) over HTTPS.
Credentials from env:
  ROUTEROS_HOST        e.g. 192.168.88.1
  ROUTEROS_USER        e.g. admin
  ROUTEROS_PASSWORD    the password
  ROUTEROS_VERIFY_TLS  true/false (default false for homelab)

Endpoints used:
  GET /rest/interface          — interface list + stats
  GET /rest/system/resource    — CPU, memory, uptime
  GET /rest/ip/address         — IP assignments
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class RouterResource:
    uptime: str
    cpu_load: int
    free_memory: int
    total_memory: int
    version: str
    board_name: str


@dataclass
class RouterInterface:
    name: str
    type: str
    running: bool
    disabled: bool
    rx_byte: int
    tx_byte: int
    rx_packet: int
    tx_packet: int
    rx_error: int
    tx_error: int
    mac_address: str


def _get_client():
    import httpx
    host = os.environ.get("ROUTEROS_HOST", "")
    user = os.environ.get("ROUTEROS_USER", "admin")
    password = os.environ.get("ROUTEROS_PASSWORD", "")
    if not host:
        raise RuntimeError("ROUTEROS_HOST not configured")
    scheme = os.environ.get("ROUTEROS_SCHEME", "https")
    verify = os.environ.get("ROUTEROS_VERIFY_TLS", "false").lower() == "true"
    return httpx.Client(
        base_url=f"{scheme}://{host}/rest",
        auth=(user, password),
        verify=verify,
        timeout=10,
    )


def get_resource() -> RouterResource:
    with _get_client() as c:
        resp = c.get("/system/resource")
        resp.raise_for_status()
        d = resp.json()
    return RouterResource(
        uptime=d.get("uptime", ""),
        cpu_load=int(d.get("cpu-load", 0)),
        free_memory=int(d.get("free-memory", 0)),
        total_memory=int(d.get("total-memory", 0)),
        version=d.get("version", ""),
        board_name=d.get("board-name", ""),
    )


def get_interfaces() -> list[RouterInterface]:
    with _get_client() as c:
        resp = c.get("/interface")
        resp.raise_for_status()
        items = resp.json()
    result = []
    for iface in items:
        result.append(RouterInterface(
            name=iface.get("name", ""),
            type=iface.get("type", ""),
            running=iface.get("running", False),
            disabled=iface.get("disabled", False),
            rx_byte=int(iface.get("rx-byte", 0)),
            tx_byte=int(iface.get("tx-byte", 0)),
            rx_packet=int(iface.get("rx-packet", 0)),
            tx_packet=int(iface.get("tx-packet", 0)),
            rx_error=int(iface.get("rx-error", 0)),
            tx_error=int(iface.get("tx-error", 0)),
            mac_address=iface.get("mac-address", ""),
        ))
    return result
