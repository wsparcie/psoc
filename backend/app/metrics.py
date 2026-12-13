"""Prometheus metrics endpoint and application-level counters/gauges.

Exposes GET /metrics in Prometheus text format.  The endpoint is restricted to
localhost (127.0.0.1) and requires no authentication so that Prometheus can
scrape it without session management.

Metric families:
  soc_alerts_total{severity,source}  — counter of ingested alerts
  soc_alerts_open_total              — gauge of currently open/active alerts
  soc_findings_total{severity}       — counter of findings created
  soc_scan_duration_seconds{scanner} — histogram of scanner run times
  soc_response_actions_total{kind,status} — counter of response actions
  soc_http_requests_total{method,path,status_code} — HTTP request counter
  soc_http_request_duration_seconds  — HTTP latency histogram
"""

from __future__ import annotations

import time
from typing import Callable

from fastapi import APIRouter, Request, Response
from fastapi.responses import PlainTextResponse
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    multiprocess,
    REGISTRY,
)

router = APIRouter(tags=["ops"])

# ---------------------------------------------------------------------------
# Metric definitions (module-level singletons)
# ---------------------------------------------------------------------------

alerts_total = Counter(
    "soc_alerts_total",
    "Total alerts ingested",
    ["severity", "source"],
)

alerts_open = Gauge(
    "soc_alerts_open_total",
    "Currently open / unacknowledged alerts",
)

findings_total = Counter(
    "soc_findings_total",
    "Total findings created",
    ["severity"],
)

scan_duration = Histogram(
    "soc_scan_duration_seconds",
    "Duration of scanner runs in seconds",
    ["scanner"],
    buckets=(0.1, 0.5, 1.0, 5.0, 15.0, 60.0),
)

response_actions_total = Counter(
    "soc_response_actions_total",
    "Response actions by kind and status",
    ["kind", "status"],
)

http_requests_total = Counter(
    "soc_http_requests_total",
    "Total HTTP requests",
    ["method", "path", "status_code"],
)

http_request_duration = Histogram(
    "soc_http_request_duration_seconds",
    "HTTP request latency",
    ["method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class PrometheusMiddleware:
    """Record HTTP request count and latency."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        method = scope.get("method", "")
        # Skip /metrics itself to avoid self-scrape noise
        if path == "/metrics":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        status_code = "500"

        async def send_wrapper(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = str(message["status"])
            await send(message)

        await self.app(scope, receive, send_wrapper)
        duration = time.perf_counter() - start
        # Normalise path to avoid high cardinality (strip numeric IDs)
        import re
        norm_path = re.sub(r"/\d+", "/{id}", path)
        http_requests_total.labels(method=method, path=norm_path, status_code=status_code).inc()
        http_request_duration.labels(method=method, path=norm_path).observe(duration)


# ---------------------------------------------------------------------------
# /metrics endpoint
# ---------------------------------------------------------------------------

@router.get("/metrics")
def metrics_endpoint(request: Request) -> Response:
    """Expose Prometheus metrics.  Only accessible from 127.0.0.1."""
    client_host = (request.client.host if request.client else "")
    if client_host not in ("127.0.0.1", "::1", ""):
        from fastapi import HTTPException
        raise HTTPException(403, detail="metrics endpoint is local-only")
    data = generate_latest(REGISTRY)
    return Response(content=data, media_type=CONTENT_TYPE_LATEST)
