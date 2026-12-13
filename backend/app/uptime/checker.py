"""Host/service uptime checker.

Supports:
  - ping (ICMP via subprocess ping -c1 -W2)
  - http / https (GET, check status code)
  - tcp (connect to host:port)

Returns CheckResult dataclass.  No real hosts contacted in tests — callers
must scope-check before calling.
"""

from __future__ import annotations

import socket
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal


CheckType = Literal["ping", "http", "https", "tcp"]


@dataclass
class CheckResult:
    host: str
    check_type: CheckType
    up: bool
    latency_ms: float | None
    status_code: int | None   # HTTP only
    error: str | None
    checked_at: datetime


def check_ping(host: str, timeout: int = 2) -> CheckResult:
    t0 = time.monotonic()
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), host],
            capture_output=True,
            timeout=timeout + 1,
        )
        up = result.returncode == 0
        latency = round((time.monotonic() - t0) * 1000, 1) if up else None
        error = None if up else "no reply"
    except subprocess.TimeoutExpired:
        up, latency, error = False, None, "timeout"
    except Exception as exc:
        up, latency, error = False, None, str(exc)
    return CheckResult(host=host, check_type="ping", up=up, latency_ms=latency,
                       status_code=None, error=error, checked_at=datetime.now(timezone.utc))


def check_http(host: str, port: int | None = None, https: bool = False,
               path: str = "/", timeout: int = 5) -> CheckResult:
    import httpx
    scheme = "https" if https else "http"
    default_port = 443 if https else 80
    p = port or default_port
    url = f"{scheme}://{host}:{p}{path}"
    t0 = time.monotonic()
    try:
        resp = httpx.get(url, timeout=timeout, follow_redirects=True,
                         verify=False)  # homelab certs may be self-signed
        up = resp.status_code < 500
        latency = round((time.monotonic() - t0) * 1000, 1)
        return CheckResult(host=host, check_type="https" if https else "http",
                           up=up, latency_ms=latency, status_code=resp.status_code,
                           error=None if up else f"HTTP {resp.status_code}",
                           checked_at=datetime.now(timezone.utc))
    except Exception as exc:
        return CheckResult(host=host, check_type="https" if https else "http",
                           up=False, latency_ms=None, status_code=None,
                           error=str(exc)[:200], checked_at=datetime.now(timezone.utc))


def check_tcp(host: str, port: int, timeout: int = 3) -> CheckResult:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        latency = round((time.monotonic() - t0) * 1000, 1)
        return CheckResult(host=host, check_type="tcp", up=True, latency_ms=latency,
                           status_code=None, error=None, checked_at=datetime.now(timezone.utc))
    except Exception as exc:
        return CheckResult(host=host, check_type="tcp", up=False, latency_ms=None,
                           status_code=None, error=str(exc)[:200],
                           checked_at=datetime.now(timezone.utc))


def run_check(check_type: str, host: str, port: int | None, path: str = "/") -> CheckResult:
    if check_type == "ping":
        return check_ping(host)
    elif check_type == "http":
        return check_http(host, port=port, https=False, path=path)
    elif check_type == "https":
        return check_http(host, port=port, https=True, path=path)
    elif check_type == "tcp":
        return check_tcp(host, port or 80)
    else:
        raise ValueError(f"unknown check_type: {check_type}")
