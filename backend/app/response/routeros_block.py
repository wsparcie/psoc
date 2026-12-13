"""MikroTik RouterOS address-list block/unblock via REST API.

Credentials from env: ROUTEROS_URL, ROUTEROS_USER, ROUTEROS_PASSWORD.
Only targets accepted by app.scope.Scope.check() may be blocked.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import httpx

from app.scope import Scope


class RouterOSBlockError(Exception):
    pass


@dataclass
class BlockResult:
    action: str          # "block" or "unblock"
    target_ip: str
    list_name: str
    entry_id: str | None  # RouterOS .id of the created entry (None on unblock)


class RouterOSBlockClient:
    def __init__(self, base_url: str, user: str, password: str, timeout: float = 10.0) -> None:
        self._base = base_url.rstrip("/")
        self._auth = (user, password)
        self._timeout = timeout

    @classmethod
    def from_env(cls) -> "RouterOSBlockClient":
        url = os.environ.get("ROUTEROS_URL", "")
        user = os.environ.get("ROUTEROS_USER", "")
        pw = os.environ.get("ROUTEROS_PASSWORD", "")
        if not url:
            raise RouterOSBlockError("ROUTEROS_URL not set")
        return cls(url, user, pw)

    def _request(self, method: str, path: str, json: dict | None = None) -> dict | list:
        url = f"{self._base}{path}"
        resp = httpx.request(
            method,
            url,
            auth=self._auth,
            json=json,
            timeout=self._timeout,
            verify=False,  # noqa: S501 — self-signed homelab cert
        )
        resp.raise_for_status()
        if resp.content:
            return resp.json()
        return {}

    def block(self, ip: str, list_name: str, comment: str = "", scope: Scope | None = None) -> BlockResult:
        """Add ip to a RouterOS address-list. Scope-checks the IP first."""
        if scope is not None and not scope.check(ip):
            raise RouterOSBlockError(f"scope rejected {ip}")
        payload: dict = {"address": ip, "list": list_name, "comment": comment}
        result = self._request("PUT", "/rest/ip/firewall/address-list", json=payload)
        entry_id = result.get(".id") if isinstance(result, dict) else None
        return BlockResult(action="block", target_ip=ip, list_name=list_name, entry_id=entry_id)

    def unblock(self, ip: str, list_name: str) -> BlockResult:
        """Remove all entries for ip from a RouterOS address-list."""
        entries = self._request("GET", f"/rest/ip/firewall/address-list?list={list_name}&address={ip}")
        if not isinstance(entries, list):
            entries = []
        removed = 0
        for entry in entries:
            eid = entry.get(".id")
            if eid:
                self._request("DELETE", f"/rest/ip/firewall/address-list/{eid}")
                removed += 1
        return BlockResult(action="unblock", target_ip=ip, list_name=list_name, entry_id=None)

    def list_blocked(self, list_name: str) -> list[dict]:
        result = self._request("GET", f"/rest/ip/firewall/address-list?list={list_name}")
        return result if isinstance(result, list) else []
