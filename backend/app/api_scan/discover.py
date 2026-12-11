"""API discovery: OpenAPI/Swagger documents and GraphQL introspection.

All network requests are made through an injected, scope-checked fetcher; an
optional Authorization header (owned APIs) can be supplied for the request but
is never stored. Discovered endpoints are stored as assets and notable exposure
as findings. An offline import path accepts a spec document directly.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api_scan.graphql import (
    GRAPHQL_PATHS,
    INTROSPECTION_QUERY,
    introspection_enabled,
)
from app.api_scan.http import base_url
from app.api_scan.openapi import SPEC_PATHS, looks_like_spec, parse_spec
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


def _store_spec(
    session: Session, host: str, base: str, url: str | None, parsed: dict
) -> tuple[dict, int]:
    endpoints = parsed["endpoints"][:MAX_ENDPOINTS]
    spec_url = url or f"{base}/(imported spec)"
    spec_asset = _upsert_asset(session, AssetKind.url, spec_url, "openapi")
    for endpoint in endpoints:
        _upsert_asset(
            session,
            AssetKind.url,
            base + endpoint["path"],
            f"{endpoint['method']} openapi",
        )
    _finding, created, _ = upsert_finding(
        session,
        fingerprint=make_fingerprint("api-spec", host, spec_url),
        title="API specification is publicly reachable",
        severity=Severity.low,
        asset=spec_asset,
        location=spec_url,
        remediation=(
            "Restrict the OpenAPI/Swagger document to authorised users if it "
            "exposes internal or undocumented endpoints."
        ),
    )
    openapi = {"url": url, **parsed, "endpoints": endpoints}
    return openapi, (1 if created else 0)


def discover_api(
    session: Session, target: str, fetcher, policy, headers: dict | None = None
) -> dict:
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
        response = fetcher(url, "GET", headers, None)
        parsed = looks_like_spec(response)
        if not parsed:
            continue
        openapi, created = _store_spec(session, host, base, url, parsed)
        result["findings_created"] += created
        result["openapi"] = openapi
        result["endpoints"] = openapi["endpoints"]
        break

    graphql_headers = {"Content-Type": "application/json", **(headers or {})}
    for path in GRAPHQL_PATHS:
        url = base + path
        policy.check(url)
        response = fetcher(url, "POST", graphql_headers, INTROSPECTION_QUERY)
        if not introspection_enabled(response):
            continue
        asset = _upsert_asset(session, AssetKind.url, url, "graphql")
        _finding, created, _ = upsert_finding(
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
        if created:
            result["findings_created"] += 1
        result["graphql"] = {"url": url, "introspection": True}
        break

    session.commit()
    return result


def import_spec(session: Session, target: str, document: dict, policy) -> dict:
    host = policy.check(target)
    base = base_url(host)
    parsed = parse_spec(document)
    if parsed is None:
        raise ValueError("not a valid OpenAPI/Swagger document")
    openapi, created = _store_spec(session, host, base, None, parsed)
    session.commit()
    return {
        "target": host,
        "base_url": base,
        "openapi": openapi,
        "graphql": None,
        "endpoints": openapi["endpoints"],
        "findings_created": created,
    }
