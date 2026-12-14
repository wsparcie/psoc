"""Network device discovery: local ARP cache + RouterOS ARP/DHCP leases."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field


@dataclass
class ArpEntry:
    ip: str
    mac: str
    iface: str
    hostname: str = ""
    source: str = "arp"


_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)


def read_arp_cache() -> list[ArpEntry]:
    """Parse /proc/net/arp for current ARP table."""
    entries: list[ArpEntry] = []
    try:
        with open("/proc/net/arp") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 6:
                    continue
                ip, _, _, mac, _, iface = parts[:6]
                if not _MAC_RE.match(mac):
                    continue
                if mac == "00:00:00:00:00:00":
                    continue
                entries.append(ArpEntry(ip=ip, mac=mac.lower(), iface=iface))
    except OSError:
        pass
    return entries


def arp_scan(subnet: str, iface: str | None = None) -> list[ArpEntry]:
    """Run arp-scan on a subnet; falls back to read_arp_cache on error."""
    args = ["arp-scan", "--quiet", subnet]
    if iface:
        args += ["--interface", iface]
    try:
        result = subprocess.run(args, capture_output=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return read_arp_cache()

    entries: list[ArpEntry] = []
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and _MAC_RE.match(parts[1]):
            entries.append(ArpEntry(ip=parts[0], mac=parts[1].lower(),
                                    iface=iface or ""))
    return entries or read_arp_cache()


def routeros_devices() -> list[ArpEntry]:
    """Fetch devices from RouterOS ARP table and DHCP leases via REST API."""
    import os
    import httpx

    host = os.environ.get("ROUTEROS_HOST", "")
    user = os.environ.get("ROUTEROS_USER", "admin")
    password = os.environ.get("ROUTEROS_PASSWORD", "")
    scheme = os.environ.get("ROUTEROS_SCHEME", "https")

    if not host:
        return []

    entries: dict[str, ArpEntry] = {}

    try:
        client = httpx.Client(
            base_url=f"{scheme}://{host}/rest",
            auth=(user, password),
            verify=False,
            timeout=10,
        )
        with client:
            # ARP table
            resp = client.get("/ip/arp", params={"dynamic": "true"})
            if resp.status_code == 200:
                for row in resp.json():
                    mac = row.get("mac-address", "").lower()
                    ip = row.get("address", "")
                    iface = row.get("interface", "")
                    if mac and ip and _MAC_RE.match(mac) and mac != "00:00:00:00:00:00":
                        entries[mac] = ArpEntry(ip=ip, mac=mac, iface=iface, source="routeros-arp")

            # DHCP leases — richer: has hostnames
            resp = client.get("/ip/dhcp-server/lease")
            if resp.status_code == 200:
                for row in resp.json():
                    mac = row.get("mac-address", "").lower()
                    ip = row.get("address", "")
                    hostname = row.get("host-name", "") or row.get("comment", "")
                    if mac and ip and _MAC_RE.match(mac):
                        if mac in entries:
                            entries[mac].hostname = hostname
                            entries[mac].source = "routeros-dhcp"
                        else:
                            entries[mac] = ArpEntry(ip=ip, mac=mac, iface="dhcp",
                                                    hostname=hostname, source="routeros-dhcp")
    except Exception:
        pass

    return list(entries.values())
