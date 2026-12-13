"""UDP syslog receiver (RFC 3164 / RFC 5424).

Listens on 127.0.0.1:SYSLOG_PORT (default 5514 — unprivileged; forward
from 514 with iptables/nftables if needed).

Parses priority (facility + severity), hostname, and message.
Forwards high-severity messages (err and above) to alert ingest.

AGENTS.md rule 9: listens on 127.0.0.1 unless SYSLOG_BIND env overrides.
Run as a background thread from main.py.
"""

from __future__ import annotations

import os
import re
import socket
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable


FACILITIES = {
    0: "kern", 1: "user", 2: "mail", 3: "daemon", 4: "auth", 5: "syslog",
    6: "lpr", 7: "news", 8: "uucp", 9: "cron", 10: "authpriv", 16: "local0",
    17: "local1", 18: "local2", 19: "local3", 20: "local4", 21: "local5",
    22: "local6", 23: "local7",
}

SEVERITIES = {
    0: "emergency", 1: "alert", 2: "critical", 3: "error",
    4: "warning", 5: "notice", 6: "info", 7: "debug",
}

_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.S)


@dataclass
class SyslogMessage:
    facility: str
    severity: str
    severity_num: int
    hostname: str
    message: str
    raw: str
    received_at: datetime
    source_ip: str


def parse_syslog(data: bytes, source_ip: str = "") -> SyslogMessage:
    text = data.decode("utf-8", errors="replace").strip()
    pri_match = _PRI_RE.match(text)
    pri = 13  # default: user.notice
    body = text
    if pri_match:
        pri = int(pri_match.group(1))
        body = pri_match.group(2).strip()
    facility_num = pri >> 3
    severity_num = pri & 0x7
    facility = FACILITIES.get(facility_num, f"fac{facility_num}")
    severity = SEVERITIES.get(severity_num, "unknown")

    # Extract hostname: first token after optional timestamp
    parts = body.split()
    hostname = parts[0] if parts else source_ip
    message = " ".join(parts[1:]) if len(parts) > 1 else body

    return SyslogMessage(
        facility=facility,
        severity=severity,
        severity_num=severity_num,
        hostname=hostname,
        message=message,
        raw=text[:1024],
        received_at=datetime.now(timezone.utc),
        source_ip=source_ip,
    )


def start_receiver(on_message: Callable[[SyslogMessage], None]) -> threading.Thread:
    """Start UDP syslog receiver in a daemon thread."""
    bind_addr = os.environ.get("SYSLOG_BIND", "127.0.0.1")
    port = int(os.environ.get("SYSLOG_PORT", "5514"))

    def _run() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_addr, port))
        except OSError:
            return
        while True:
            try:
                data, addr = sock.recvfrom(65535)
                msg = parse_syslog(data, source_ip=addr[0])
                on_message(msg)
            except Exception:
                continue

    t = threading.Thread(target=_run, daemon=True, name="syslog-receiver")
    t.start()
    return t
