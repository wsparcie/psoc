"""ARP-based network device discovery.

Reads /proc/net/arp for the local ARP cache (Linux).
Optionally triggers an arping/arp-scan via subprocess for active sweeps.
Never uses shell=True (AGENTS.md rule 4).

Returns list[ArpEntry].
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass


@dataclass
class ArpEntry:
    ip: str
    mac: str
    iface: str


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
