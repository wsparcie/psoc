"""WAN / internet connectivity monitor.

Checks:
  - Latency: ICMP ping to WAN_PING_TARGETS (default: 1.1.1.1 8.8.8.8)
  - HTTP reachability: GET WAN_HTTP_TARGET (default: https://cloudflare.com/cdn-cgi/trace)
  - Speedtest: runs `speedtest-cli --json` if available; silently skipped otherwise

All subprocess calls use argument lists (AGENTS.md rule 4).
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field


@dataclass
class WanResult:
    ping_targets: list[dict]       # [{host, latency_ms, up}]
    http_up: bool
    http_latency_ms: float | None
    download_mbps: float | None
    upload_mbps: float | None
    speedtest_error: str | None


def _ping_host(host: str, timeout: int = 2) -> dict:
    t0 = time.monotonic()
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), host],
            capture_output=True, timeout=timeout + 1,
        )
        up = result.returncode == 0
        latency = round((time.monotonic() - t0) * 1000, 1) if up else None
        return {"host": host, "up": up, "latency_ms": latency}
    except Exception:
        return {"host": host, "up": False, "latency_ms": None}


def _check_http(url: str) -> tuple[bool, float | None]:
    import httpx
    t0 = time.monotonic()
    try:
        resp = httpx.get(url, timeout=10, follow_redirects=True)
        ok = resp.status_code < 500
        return ok, round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        return False, None


def _run_speedtest() -> tuple[float | None, float | None, str | None]:
    try:
        result = subprocess.run(
            ["speedtest-cli", "--json", "--secure"],
            capture_output=True, timeout=120,
        )
        if result.returncode != 0:
            return None, None, "speedtest-cli failed"
        data = json.loads(result.stdout)
        dl = round(data["download"] / 1_000_000, 2)
        ul = round(data["upload"] / 1_000_000, 2)
        return dl, ul, None
    except FileNotFoundError:
        return None, None, None   # not installed — not an error
    except Exception as exc:
        return None, None, str(exc)[:200]


def check_wan() -> WanResult:
    targets = os.environ.get("WAN_PING_TARGETS", "1.1.1.1 8.8.8.8").split()
    http_url = os.environ.get("WAN_HTTP_TARGET", "https://cloudflare.com/cdn-cgi/trace")
    run_speed = os.environ.get("WAN_SPEEDTEST", "false").lower() == "true"

    ping_results = [_ping_host(t) for t in targets]
    http_up, http_latency = _check_http(http_url)

    dl, ul, speed_err = None, None, None
    if run_speed:
        dl, ul, speed_err = _run_speedtest()

    return WanResult(
        ping_targets=ping_results,
        http_up=http_up,
        http_latency_ms=http_latency,
        download_mbps=dl,
        upload_mbps=ul,
        speedtest_error=speed_err,
    )
