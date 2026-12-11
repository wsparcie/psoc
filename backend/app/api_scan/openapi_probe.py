"""Generate and run safe requests from an OpenAPI document.

Only documented GET/HEAD endpoints without path parameters are called, a bounded
number of times, after explicit approval. 5xx responses and reachable
sensitive-looking paths become findings.
"""

from sqlalchemy.orm import Session

from app.api_scan.discover import _upsert_asset
from app.api_scan.fuzz import ApprovalRequired
from app.api_scan.http import base_url
from app.api_scan.openapi import parse_spec
from app.findings_store import make_fingerprint, upsert_finding
from app.models import AssetKind, Severity

SENSITIVE = ("admin", "internal", "debug", "config", "secret", "private")


def build_requests(document: dict, base: str, max_requests: int = 20) -> list[dict]:
    parsed = parse_spec(document)
    if parsed is None:
        raise ValueError("not a valid OpenAPI/Swagger document")
    requests: list[dict] = []
    for endpoint in parsed["endpoints"]:
        if endpoint["method"] not in ("GET", "HEAD"):
            continue
        path = endpoint["path"]
        if "{" in path:
            # No safe value for path parameters; skip rather than guess.
            continue
        requests.append(
            {"method": endpoint["method"], "path": path, "url": base + path}
        )
        if len(requests) >= max_requests:
            break
    return requests


def probe_openapi(
    session: Session,
    target: str,
    document: dict,
    fetcher,
    policy,
    *,
    approved: bool,
    headers: dict | None = None,
    max_requests: int = 20,
    sleep=None,
) -> dict:
    if not approved:
        raise ApprovalRequired("explicit human approval required")

    host = policy.check(target)
    base = base_url(host)
    requests = build_requests(document, base, max_requests)
    results = []
    created_count = 0

    for request in requests:
        policy.check(request["url"])
        response = fetcher(request["url"], request["method"], headers, None)
        entry = {**request, "status": response.status}
        finding = None
        severity = None
        if response.status >= 500:
            severity = Severity.high
            finding = f"Server error on documented endpoint {request['path']}"
        elif response.status == 200 and any(
            word in request["path"].lower() for word in SENSITIVE
        ):
            severity = Severity.medium
            finding = f"Sensitive documented endpoint reachable: {request['path']}"
        if finding is not None:
            asset = _upsert_asset(session, AssetKind.url, request["url"])
            _row, created, _reopened = upsert_finding(
                session,
                fingerprint=make_fingerprint(
                    "openapi-probe",
                    host,
                    request["method"],
                    request["path"],
                    str(response.status),
                ),
                title=finding,
                severity=severity,
                asset=asset,
                location=request["url"],
                remediation="Review access controls and fix the server error.",
            )
            entry["finding"] = finding
            if created:
                created_count += 1
        results.append(entry)
        if sleep is not None:
            sleep(0.2)

    session.commit()
    return {
        "target": host,
        "base_url": base,
        "requests": results,
        "findings_created": created_count,
    }
