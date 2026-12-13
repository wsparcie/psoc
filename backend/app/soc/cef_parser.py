"""CEF (Common Event Format) log parser → normalized alert dict.

Handles CEF:0 format as emitted by Palo Alto, FortiGate, and others:
  CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension

Severity is 0–10; mapped to our Severity enum.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from app.models import Severity
from app.soc.alerts import parse_time


_CEF_HEADER = re.compile(
    r"^CEF:(\d+)\|"
    r"([^|]*)\|"   # device vendor
    r"([^|]*)\|"   # device product
    r"([^|]*)\|"   # device version
    r"([^|]*)\|"   # signature ID
    r"([^|]*)\|"   # name
    r"([^|]*)\|"   # severity
    r"(.*)$",      # extension
    re.DOTALL,
)

_EXT_KV = re.compile(r"(\w+)=((?:[^\\=]|\\.)*?)(?=\s+\w+=|$)")


def _parse_ext(ext: str) -> dict[str, str]:
    """Parse CEF extension key=value pairs."""
    result: dict[str, str] = {}
    for m in _EXT_KV.finditer(ext):
        result[m.group(1)] = m.group(2).replace("\\=", "=").replace("\\n", "\n")
    return result


def _cef_severity(raw: str) -> Severity:
    try:
        v = int(raw)
    except (ValueError, TypeError):
        return Severity.info
    if v >= 9:
        return Severity.critical
    if v >= 7:
        return Severity.high
    if v >= 5:
        return Severity.medium
    if v >= 3:
        return Severity.low
    return Severity.info


def parse_cef(line: str) -> dict | None:
    """Parse one CEF log line. Returns normalized alert dict or None."""
    line = line.strip()
    if not line.startswith("CEF:"):
        return None

    m = _CEF_HEADER.match(line)
    if not m:
        return None

    _ver, vendor, product, _dev_ver, sig_id, name, raw_sev, ext_str = m.groups()
    ext = _parse_ext(ext_str.strip())

    severity = _cef_severity(raw_sev.strip())
    src_ip = ext.get("src") or ext.get("sourceAddress")
    dst_ip = ext.get("dst") or ext.get("destinationAddress")
    dst_port_raw = ext.get("dpt") or ext.get("destinationPort")
    dst_port = int(dst_port_raw) if dst_port_raw and dst_port_raw.isdigit() else None
    proto = ext.get("proto") or ext.get("transportProtocol")

    # Timestamp: rt (epoch ms) or start (ISO / epoch)
    ts: datetime | None = None
    rt = ext.get("rt") or ext.get("start")
    if rt:
        if rt.isdigit():
            ts = datetime.fromtimestamp(int(rt) / 1000, tz=timezone.utc)
        else:
            ts = parse_time(rt)
    if ts is None:
        ts = datetime.now(timezone.utc)

    msg = ext.get("msg") or ext.get("message") or name
    external_id = ext.get("externalId") or sig_id or None

    mitre = []
    mitre_raw = ext.get("cs1") or ""  # Palo Alto puts technique ID in cs1
    if re.match(r"T\d{4}", mitre_raw):
        mitre = [mitre_raw]

    return {
        "source_ip": src_ip,
        "dest_ip": dst_ip,
        "dest_port": dst_port,
        "protocol": proto,
        "event_time": ts.isoformat(),
        "severity": severity.value,
        "title": f"{vendor}/{product}: {name}",
        "description": msg,
        "source": "cef",
        "external_id": external_id,
        "mitre_techniques": mitre,
        "raw": {"vendor": vendor, "product": product, "sig_id": sig_id},
    }
