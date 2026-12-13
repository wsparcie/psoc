"""Proxmox VE API client.

Credentials from env:
  PROXMOX_HOST      e.g. 192.168.1.10:8006
  PROXMOX_USER      e.g. root@pam
  PROXMOX_TOKEN_ID  e.g. soc-center
  PROXMOX_TOKEN     the secret value
  PROXMOX_VERIFY_TLS  true/false (default false for homelab)

Uses API token auth (no session cookies needed).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass
class VMInfo:
    vmid: int
    name: str
    node: str
    vm_type: str      # qemu or lxc
    status: str       # running, stopped, paused
    cpu: float | None
    mem_mb: float | None
    maxmem_mb: float | None
    uptime_s: int | None
    snapshot_count: int


def _client():
    import httpx
    host = os.environ.get("PROXMOX_HOST", "")
    user = os.environ.get("PROXMOX_USER", "")
    token_id = os.environ.get("PROXMOX_TOKEN_ID", "")
    token = os.environ.get("PROXMOX_TOKEN", "")
    if not host:
        raise RuntimeError("PROXMOX_HOST not configured")
    verify = os.environ.get("PROXMOX_VERIFY_TLS", "false").lower() == "true"
    base = f"https://{host}/api2/json"
    headers = {"Authorization": f"PVEAPIToken={user}!{token_id}={token}"}
    return httpx.Client(base_url=base, headers=headers, verify=verify, timeout=10), base


def list_vms() -> list[VMInfo]:
    client, _ = _client()
    with client as c:
        nodes_resp = c.get("/nodes")
        nodes_resp.raise_for_status()
        nodes = [n["node"] for n in nodes_resp.json().get("data", [])]

        vms: list[VMInfo] = []
        for node in nodes:
            for vm_type in ("qemu", "lxc"):
                resp = c.get(f"/nodes/{node}/{vm_type}")
                if resp.status_code != 200:
                    continue
                for vm in resp.json().get("data", []):
                    mem = vm.get("mem")
                    maxmem = vm.get("maxmem")
                    vms.append(VMInfo(
                        vmid=int(vm.get("vmid", 0)),
                        name=vm.get("name", str(vm.get("vmid", ""))),
                        node=node,
                        vm_type=vm_type,
                        status=vm.get("status", "unknown"),
                        cpu=vm.get("cpu"),
                        mem_mb=mem / 1024 / 1024 if mem else None,
                        maxmem_mb=maxmem / 1024 / 1024 if maxmem else None,
                        uptime_s=vm.get("uptime"),
                        snapshot_count=0,
                    ))
    return vms
