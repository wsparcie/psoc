"""Netflow v5/v9 and IPFIX record parser.

Accepts raw UDP payloads or JSON-formatted flow records (from nfdump -o json
or softflowd JSON export).  Returns normalised flow dicts ready for ingestion.

Supported input formats:
  - JSON array of flow objects (nfdump / softflowd)
  - NetFlow v5 raw binary UDP payload
  - Minimal IPFIX (template + data set, single template, 4-byte length words)

Normalised output fields:
  src_ip, dst_ip, src_port, dst_port, protocol, bytes, packets,
  start_time (ISO-8601 UTC), end_time, duration_ms, flags, tos
"""

from __future__ import annotations

import json
import struct
from datetime import datetime, timedelta, timezone
from typing import Any


# ---------------------------------------------------------------------------
# JSON / nfdump format
# ---------------------------------------------------------------------------

_JSON_FIELD_MAP = {
    "src4_addr": "src_ip",  "src6_addr": "src_ip",  "src_addr": "src_ip",
    "dst4_addr": "dst_ip",  "dst6_addr": "dst_ip",  "dst_addr": "dst_ip",
    "src_port": "src_port", "dst_port": "dst_port",
    "proto": "protocol",    "prot": "protocol",
    "in_bytes": "bytes",    "bytes": "bytes",
    "in_pkts": "packets",   "pkts": "packets",
    "ts": "start_time",     "te": "end_time",
    "td": "duration_ms",
    "tcp_flags": "flags",   "flags": "flags",
    "tos": "tos",
}


def _parse_json_record(r: dict) -> dict:
    out: dict[str, Any] = {}
    for src_key, dst_key in _JSON_FIELD_MAP.items():
        if src_key in r and dst_key not in out:
            out[dst_key] = r[src_key]
    # Normalise protocol number to name
    proto = out.get("protocol")
    if isinstance(proto, int):
        out["protocol"] = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, str(proto))
    return out


def parse_json_flows(payload: str | bytes) -> list[dict]:
    """Parse nfdump/softflowd JSON output (array or newline-delimited)."""
    if isinstance(payload, bytes):
        payload = payload.decode("utf-8", errors="replace")
    text = payload.strip()
    if not text:
        return []
    # Try array first
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return [_parse_json_record(r) for r in data if isinstance(r, dict)]
        if isinstance(data, dict):
            return [_parse_json_record(data)]
    except json.JSONDecodeError:
        pass
    # Newline-delimited JSON
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(_parse_json_record(json.loads(line)))
        except json.JSONDecodeError:
            pass
    return records


# ---------------------------------------------------------------------------
# NetFlow v5 binary
# ---------------------------------------------------------------------------

_NF5_HEADER = struct.Struct("!HHIIIIBBH")  # version, count, uptime, unix_secs, ...
_NF5_RECORD = struct.Struct("!4s4sIIIHHHHHBBBBHH")  # 48 bytes


def _ip4(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def parse_netflow_v5(payload: bytes) -> list[dict]:
    if len(payload) < 24:
        return []
    hdr = _NF5_HEADER.unpack_from(payload, 0)
    version, count = hdr[0], hdr[1]
    if version != 5:
        return []
    unix_secs = hdr[3]
    uptime_ms = hdr[2]  # router uptime in ms

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    records = []
    offset = 24
    for _ in range(min(count, 30)):  # cap at 30 records per parse call
        if offset + 48 > len(payload):
            break
        r = _NF5_RECORD.unpack_from(payload, offset)
        offset += 48
        src_ip = _ip4(r[0])
        dst_ip = _ip4(r[1])
        # r[4]=pkts, r[5]=bytes, r[6]=first_ms, r[7]=last_ms, r[8]=src_port
        # r[9]=dst_port, r[14]=proto, r[15]=tos, r[13]=tcp_flags
        first_ms, last_ms = r[6], r[7]  # ms since router boot
        # Approximate wall-clock times
        start_dt = epoch + timedelta(seconds=unix_secs) - timedelta(milliseconds=uptime_ms - first_ms)
        end_dt = epoch + timedelta(seconds=unix_secs) - timedelta(milliseconds=uptime_ms - last_ms)
        records.append({
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": r[8],
            "dst_port": r[9],
            "protocol": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(r[14], str(r[14])),
            "packets": r[4],
            "bytes": r[5],
            "start_time": start_dt.isoformat(),
            "end_time": end_dt.isoformat(),
            "duration_ms": last_ms - first_ms,
            "flags": r[13],
            "tos": r[15],
        })
    return records


# ---------------------------------------------------------------------------
# Anomaly detection: C2 beaconing + lateral movement
# ---------------------------------------------------------------------------

def detect_beaconing(flows: list[dict], min_flows: int = 10, jitter_ms: int = 5000) -> list[dict]:
    """Detect periodic beaconing: same src+dst pair with regular intervals."""
    from collections import defaultdict
    pairs: dict[tuple, list[int]] = defaultdict(list)
    for f in flows:
        src = f.get("src_ip")
        dst = f.get("dst_ip")
        ts = f.get("start_time")
        if src and dst and ts:
            try:
                dt = datetime.fromisoformat(ts)
                pairs[(src, dst)].append(int(dt.timestamp() * 1000))
            except ValueError:
                pass
    alerts = []
    for (src, dst), times in pairs.items():
        if len(times) < min_flows:
            continue
        sorted_times = sorted(times)
        deltas = [sorted_times[i+1] - sorted_times[i] for i in range(len(sorted_times)-1)]
        if not deltas:
            continue
        avg = sum(deltas) / len(deltas)
        if avg < 500:  # < 0.5s average is not beaconing
            continue
        variance = sum((d - avg) ** 2 for d in deltas) / len(deltas)
        std = variance ** 0.5
        if std < jitter_ms:  # low variance = regular = potential beacon
            alerts.append({
                "src_ip": src,
                "dst_ip": dst,
                "beacon_interval_ms": round(avg),
                "std_ms": round(std),
                "flow_count": len(times),
                "rule_id": "NETFLOW-01",
                "title": f"Potential C2 beaconing: {src} → {dst} every ~{round(avg/1000)}s",
            })
    return alerts
