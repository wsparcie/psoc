"""API discovery: OpenAPI/Swagger documents and GraphQL introspection.

All requests are made through an injected, scope-checked fetcher. Discovered
endpoints are stored as assets; notable exposure is recorded as a finding.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api_scan.graphql import (
    GRAPHQL_PATHS,
    INTROSPECTION_QUERY,
    introspection_enabled,
)
from app.api_scan.http import base_url
from app.api_scan.openapi import SPEC_PATHS, looks_like_spec
from app.findings_store import make_fingerprint, upsert_finding
from app.models import Asset, AssetKind, Severity

MAX_ENDPOINTS = 200


def _upsert_asset(
    session: Session, kind: AssetKind, value: str, technology: str | None = None
) -> Asset:
    asset = session.execute(
        select(Asset).where(Asset.kind == kind, Asset.value == value)
    ).scalar_one_or_none()
    if asset is None:
        asset = Asset(kind=kind, value=value, technologies=[])
        session.add(asset)
        session.flush()
    if technology and technology not in (asset.technologies or []):
        asset.technologies = sorted({*(asset.technologies or []), technology})
    return asset


def discover_api(session: Session, target: str, fetcher, policy) -> dict:
    host = policy.check(target)
    base = base_url(host)
    result = {
        "target": host,
        "base_url": base,
        "openapi": None,
        "graphql": None,
        "endpoints": [],
        "findings_created": 0,
    }

    for path in SPEC_PATHS:
        url = base + path
        policy.check(url)
        response = fetcher(url, "GET", None, None)
        parsed = looks_like_spec(response)
        if not parsed:
            continue
        spec_asset = _upsert_asset(session, AssetKind.url, url, "openapi")
        endpoints = parsed["endpoints"][:MAX_ENDPOINTS]
        for endpoint in endpoints:
            _upsert_asset(
                session,
                AssetKind.url,
                base + endpoint["path"],
                f"{endpoint['method']} openapi",
            )
        finding, created, _ = upsert_finding(
            session,
            fingerprint=make_fingerprint("api-spec", host, url),
            title="API specification is publicly reachable",
            severity=Severity.low,
            asset=spec_asset,
            location=url,
            remediation=(
                "Restrict the OpenAPI/Swagger document to authorised users if it "
                "exposes internal or undocumented endpoints."
            ),
        )
        del finding
        if created:
            result["findings_created"] += 1
        result["openapi"] = {"url": url, **parsed, "endpoints": endpoints}
        result["endpoints"] = endpoints
        break

    for path in GRAPHQL_PATHS:
        url = base + path
        policy.check(url)
        response = fetcher(
            url,
            "POST",
            {"Content-Type": "application/json"},
            INTROSPECTION_QUERY,
        )
        if not introspection_enabled(response):
            continue
        asset = _upsert_asset(session, AssetKind.url, url, "graphql")
        finding, created, _ = upsert_finding(
            session,
            fingerprint=make_fingerprint("graphql-introspection", host, url),
            title="GraphQL introspection is enabled",
            severity=Severity.medium,
            asset=asset,
            location=url,
            reproduction=INTROSPECTION_QUERY["query"],
            remediation=(
                "Disable introspection in production or restrict it to "
                "authenticated operators."
            ),
        )
        del finding
        if created:
            result["findings_created"] += 1
        result["graphql"] = {"url": url, "introspection": True}
        break

    session.commit()
    return result
