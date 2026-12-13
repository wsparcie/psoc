"""Loki client for fetching Zeek flow/DNS context around an alert.

Queries the Zeek conn and dns log streams for traffic involving a given IP
within a time window around the alert timestamp. Results are used to identify
co-located devices (e.g. a phone's WiFi IP vs. its VPN tunnel IP).
"""

import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone


def _aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class LokiClient:
    def __init__(self, base_url: str):
        self._base_url = base_url.rstrip("/")

    @classmethod
    def from_env(cls) -> "LokiClient | None":
        url = os.environ.get("LOKI_URL")
        return cls(url) if url else None

    def _query(self, logql: str, start: datetime, end: datetime, limit: int = 50) -> list[dict]:
        params = {
            "query": logql,
            "start": str(int(_aware(start).timestamp() * 1e9)),
            "end": str(int(_aware(end).timestamp() * 1e9)),
            "limit": str(limit),
        }
        url = (
            f"{self._base_url}/loki/api/v1/query_range?"
            + urllib.parse.urlencode(params)
        )
        request = urllib.request.Request(url)
        try:
            with urllib.request.urlopen(request, timeout=15) as resp:
                data = json.loads(resp.read())
        except Exception:
            return []

        results = []
        for stream in (data.get("data") or {}).get("result") or []:
            for _ts, line in stream.get("values") or []:
                try:
                    results.append(json.loads(line))
                except (json.JSONDecodeError, ValueError):
                    results.append({"raw": line})
        return results

    def flows_for_ip(
        self,
        ip: str,
        event_time: datetime,
        window_seconds: int = 120,
    ) -> list[dict]:
        start = _aware(event_time) - timedelta(seconds=window_seconds)
        end = _aware(event_time) + timedelta(seconds=window_seconds)
        escaped = ip.replace(".", r"\.")
        return self._query(
            f'{{job="zeek", logtype="conn"}} |= "{ip}"',
            start,
            end,
        )

    def dns_for_ip(
        self,
        ip: str,
        event_time: datetime,
        window_seconds: int = 120,
    ) -> list[dict]:
        start = _aware(event_time) - timedelta(seconds=window_seconds)
        end = _aware(event_time) + timedelta(seconds=window_seconds)
        return self._query(
            f'{{job="zeek", logtype="dns"}} |= "{ip}"',
            start,
            end,
        )

    def find_colocated_device(
        self,
        unknown_ip: str,
        vlan_ip_prefix: str,
        event_time: datetime,
        window_seconds: int = 120,
    ) -> dict | None:
        """Find a known-subnet IP that was active on the same VLAN near event_time.

        Returns the conn record most likely belonging to the same device as
        unknown_ip (e.g. the WiFi IP when unknown_ip is a VPN tunnel address).
        """
        flows = self.flows_for_ip(unknown_ip, event_time, window_seconds)
        # Look for flows where the destination is unknown_ip — those come from
        # a machine that knows its MAC and IP, which is the actual device.
        for flow in flows:
            orig = flow.get("id.orig_h") or flow.get("orig_h")
            resp = flow.get("id.resp_h") or flow.get("resp_h")
            for candidate in (orig, resp):
                if candidate and candidate != unknown_ip:
                    if candidate.startswith(vlan_ip_prefix):
                        return {"ip": candidate, "flow": flow}
        return None
