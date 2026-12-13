"""Network UPS Tools (NUT) client.

Communicates with upsd via TCP (NUT protocol).
Env vars:
  NUT_HOST      upsd host (default 127.0.0.1)
  NUT_PORT      upsd port (default 3493)
  NUT_UPS       UPS name (default ups)
  NUT_USER      optional username
  NUT_PASSWORD  optional password

Returns UpsStatus dataclass with the most useful variables.
"""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass


@dataclass
class UpsStatus:
    name: str
    status: str           # OL = on-line, OB = on battery, LB = low battery
    battery_charge: float | None   # percent
    battery_runtime: int | None    # seconds
    load: float | None             # percent
    input_voltage: float | None
    output_voltage: float | None
    on_battery: bool
    low_battery: bool


def _upsd_query(host: str, port: int, ups: str,
                user: str | None, password: str | None) -> dict:
    """Connect to upsd, login if credentials given, fetch all variables."""
    with socket.create_connection((host, port), timeout=10) as sock:
        f = sock.makefile("rwb")

        def _send(cmd: str) -> str:
            sock.sendall((cmd + "\n").encode())
            return sock.recv(4096).decode("utf-8", errors="replace").strip()

        if user and password:
            _send(f"USERNAME {user}")
            _send(f"PASSWORD {password}")

        sock.sendall(f"LIST VAR {ups}\n".encode())
        buf = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if b"END LIST VAR" in buf:
                break

    data: dict[str, str] = {}
    for line in buf.decode("utf-8", errors="replace").splitlines():
        if line.startswith(f"VAR {ups} "):
            parts = line.split(" ", 3)
            if len(parts) == 4:
                key = parts[2]
                value = parts[3].strip('"')
                data[key] = value
    return data


def get_ups_status() -> UpsStatus:
    host = os.environ.get("NUT_HOST", "127.0.0.1")
    port = int(os.environ.get("NUT_PORT", "3493"))
    ups = os.environ.get("NUT_UPS", "ups")
    user = os.environ.get("NUT_USER") or None
    password = os.environ.get("NUT_PASSWORD") or None

    data = _upsd_query(host, port, ups, user, password)

    status = data.get("ups.status", "UNKNOWN")
    charge = float(data["battery.charge"]) if "battery.charge" in data else None
    runtime = int(float(data["battery.runtime"])) if "battery.runtime" in data else None
    load = float(data["ups.load"]) if "ups.load" in data else None
    input_v = float(data["input.voltage"]) if "input.voltage" in data else None
    output_v = float(data["output.voltage"]) if "output.voltage" in data else None

    return UpsStatus(
        name=ups,
        status=status,
        battery_charge=charge,
        battery_runtime=runtime,
        load=load,
        input_voltage=input_v,
        output_voltage=output_v,
        on_battery="OB" in status,
        low_battery="LB" in status,
    )
