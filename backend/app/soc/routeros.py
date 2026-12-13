"""RouterOS REST API client (read-only) for alert enrichment.

Queries /ip/arp and /ip/dhcp-server/lease to identify devices by IP.
Credentials come from environment variables; the client is optional —
enrichment simply skips when no URL is configured.
"""

import json
import os
import urllib.request
import urllib.parse
from dataclasses import dataclass


@dataclass
class DeviceInfo:
    ip: str
    mac_address: str | None = None
    hostname: str | None = None
    dhcp_server: str | None = None
    dhcp_status: str | None = None
    last_seen: str | None = None


class RouterOSClient:
    def __init__(self, base_url: str, username: str, password: str):
        self._base_url = base_url.rstrip("/")
        self._auth = (username, password)

    @classmethod
    def from_env(cls) -> "RouterOSClient | None":
        url = os.environ.get("ROUTEROS_URL")
        user = os.environ.get("ROUTEROS_USER")
        password = os.environ.get("ROUTEROS_PASSWORD")
        if not (url and user and password):
            return None
        return cls(url, user, password)

    def _get(self, path: str) -> list[dict]:
        import base64
        import ssl
        credentials = base64.b64encode(
            f"{self._auth[0]}:{self._auth[1]}".encode()
        ).decode()
        url = f"{self._base_url}/rest{path}"
        request = urllib.request.Request(
            url, headers={"Authorization": f"Basic {credentials}"}
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(request, context=ctx, timeout=10) as resp:
            return json.loads(resp.read())

    def lookup_ip(self, ip: str) -> DeviceInfo:
        info = DeviceInfo(ip=ip)

        try:
            arp_rows = self._get("/ip/arp")
            for row in arp_rows:
                if row.get("address") == ip:
                    info.mac_address = row.get("mac-address")
                    break
        except Exception:
            pass

        try:
            leases = self._get("/ip/dhcp-server/lease")
            for row in leases:
                if row.get("address") == ip:
                    info.mac_address = info.mac_address or row.get("mac-address")
                    info.hostname = row.get("host-name")
                    info.dhcp_server = row.get("server")
                    info.dhcp_status = row.get("status")
                    info.last_seen = row.get("last-seen")
                    break
                # also match by MAC if we found it from ARP
                if (
                    info.mac_address
                    and row.get("mac-address") == info.mac_address
                    and not info.hostname
                ):
                    info.hostname = row.get("host-name")
                    info.dhcp_server = row.get("server")
                    info.dhcp_status = row.get("status")
                    info.last_seen = row.get("last-seen")
        except Exception:
            pass

        return info
