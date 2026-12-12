"""Bounded, approval-gated API exposure probe.

Only a short, fixed list of well-known sensitive paths is requested with GET;
nothing is exploited. A 200 on a known-leaky path is recorded as a finding.
"""

from sqlalchemy.orm import Session

from app.api_scan.discover import _upsert_asset
from app.api_scan.http import base_url
from app.findings_store import make_fingerprint, upsert_finding
from app.models import AssetKind, Severity


class ApprovalRequired(PermissionError):
    pass


PROBE_PATHS = (
    "/.env",
    "/.git/config",
    "/server-status",
    "/phpinfo.php",
    "/actuator/env",
    "/actuator/health",
    "/metrics",
    "/debug",
    "/api/users",
    "/admin",
)

# Paths that legitimately leaking their contents is a finding.
LEAK_SEVERITY = {
    "/.env": Severity.high,
    "/.git/config": Severity.high,
    "/server-status": Severity.medium,
    "/phpinfo.php": Severity.medium,
    "/actuator/env": Severity.high,
    "/metrics": Severity.low,
}


def fuzz_api(
    session: Session,
    target: str,
    fetcher,
    policy,
    *,
    approved: bool,
    sleep=None,
) -> dict:
    if not approved:
        raise ApprovalRequired("explicit human approval required")

    host = policy.check(target)
    base = base_url(host)
    results = []
    created_count = 0

    for path in PROBE_PATHS:
        url = base + path
        policy.check(url)
        response = fetcher(url, "GET", None, None)
        entry = {"path": path, "url": url, "status": response.status}
        if response.status == 200 and path in LEAK_SEVERITY:
            asset = _upsert_asset(session, AssetKind.url, url)
            _finding, created, _reopened = upsert_finding(
                session,
                fingerprint=make_fingerprint("api-exposure", host, path),
                title=f"Sensitive path exposed: {path}",
                severity=LEAK_SEVERITY[path],
                asset=asset,
                location=url,
                impact="The path returns content that may expose secrets or internals.",
                remediation="Remove or restrict access to this path.",
            )
            entry["exposed"] = True
            if created:
                created_count += 1
        elif response.status in (401, 403):
            entry["protected"] = True
        elif response.status >= 500:
            entry["server_error"] = True
        results.append(entry)
        if sleep is not None:
            sleep(0.2)

    session.commit()
    return {
        "target": host,
        "base_url": base,
        "results": results,
        "findings_created": created_count,
    }
