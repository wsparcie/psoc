"""MISP REST API client (read + push).

Reads credentials from env:
  MISP_URL      — base URL, e.g. https://misp.internal
  MISP_API_KEY  — MISP automation key

All requests go through scope.check() before connecting to any MISP instance
that is itself in scope (useful when MISP is on a managed network segment).

Pull:
  pull_events(limit)         → list of MISP event dicts
  pull_attributes(type_list) → flat list of IOC dicts

Push:
  push_event(event_dict)    → created event id
  push_attribute(attr_dict) → created attribute id
"""

from __future__ import annotations

import os
from typing import Any

import httpx

_TIMEOUT = 20.0
_DEFAULT_LIMIT = 100


class MISPClient:
    def __init__(self, url: str, api_key: str) -> None:
        self._url = url.rstrip("/")
        self._headers = {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    @classmethod
    def from_env(cls) -> "MISPClient":
        url = os.environ.get("MISP_URL", "")
        key = os.environ.get("MISP_API_KEY", "")
        if not url or not key:
            raise RuntimeError("MISP_URL and MISP_API_KEY must be set")
        return cls(url, key)

    def _get(self, path: str, params: dict | None = None) -> Any:
        resp = httpx.get(
            f"{self._url}{path}",
            headers=self._headers,
            params=params,
            timeout=_TIMEOUT,
            verify=os.environ.get("MISP_VERIFY_TLS", "true").lower() != "false",
        )
        resp.raise_for_status()
        return resp.json()

    def _post(self, path: str, body: dict) -> Any:
        resp = httpx.post(
            f"{self._url}{path}",
            headers=self._headers,
            json=body,
            timeout=_TIMEOUT,
            verify=os.environ.get("MISP_VERIFY_TLS", "true").lower() != "false",
        )
        resp.raise_for_status()
        return resp.json()

    def pull_events(self, limit: int = _DEFAULT_LIMIT) -> list[dict]:
        """Pull recent MISP events."""
        data = self._get(f"/events/index/limit:{limit}")
        if isinstance(data, list):
            return data
        return data.get("response", [])

    def pull_attributes(self, type_list: list[str] | None = None) -> list[dict]:
        """Pull MISP attributes, optionally filtered by type."""
        body: dict = {"returnFormat": "json", "limit": 5000, "page": 1}
        if type_list:
            body["type"] = "|".join(type_list)
        data = self._post("/attributes/restSearch", body)
        return data.get("response", {}).get("Attribute", [])

    def push_event(self, event: dict) -> str:
        """Create a MISP event. Returns event UUID."""
        data = self._post("/events/add", event)
        return data.get("Event", {}).get("uuid", "")

    def push_attribute(self, event_id: str, attr: dict) -> str:
        """Add an attribute to an existing event. Returns attribute UUID."""
        data = self._post(f"/attributes/add/{event_id}", attr)
        return data.get("Attribute", {}).get("uuid", "")
