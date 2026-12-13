"""Query crt.sh Certificate Transparency logs for a domain.

Uses the crt.sh JSON API (GET https://crt.sh/?q=%.domain.com&output=json).
Only scope-approved domains may be queried. Results are untrusted external
data: they are never rendered as HTML and never executed.

The caller is responsible for scope-checking the domain before passing it
in. We enforce it with an explicit scope parameter.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

import httpx

from app.scope import Scope


CRTSH_URL = "https://crt.sh/"
_TIMEOUT = 20.0


@dataclass
class CertEntry:
    cert_id: int
    logged_at: datetime | None
    not_before: datetime | None
    not_after: datetime | None
    common_name: str
    name_value: str   # may contain SANs separated by newlines
    issuer_cn: str


class CTError(Exception):
    pass


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.fromisoformat(raw)
        except ValueError:
            pass
    return None


def query_crtsh(domain: str, scope: Scope, wildcard: bool = True) -> list[CertEntry]:
    """Query crt.sh for certificates issued for domain. Scope-checks first."""
    if not scope.check(domain):
        raise CTError(f"scope rejected {domain}")

    q = f"%.{domain}" if wildcard else domain
    try:
        resp = httpx.get(
            CRTSH_URL,
            params={"q": q, "output": "json"},
            timeout=_TIMEOUT,
            headers={"Accept": "application/json"},
            follow_redirects=True,
        )
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        raise CTError(f"crt.sh request failed: {exc}") from exc

    try:
        data = resp.json()
    except Exception as exc:
        raise CTError(f"crt.sh returned non-JSON: {exc}") from exc

    if not isinstance(data, list):
        return []

    entries: list[CertEntry] = []
    seen_ids: set[int] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        cert_id = int(item.get("id") or 0)
        if cert_id in seen_ids:
            continue
        seen_ids.add(cert_id)
        entries.append(CertEntry(
            cert_id=cert_id,
            logged_at=_parse_dt(item.get("entry_timestamp")),
            not_before=_parse_dt(item.get("not_before")),
            not_after=_parse_dt(item.get("not_after")),
            common_name=str(item.get("common_name") or ""),
            name_value=str(item.get("name_value") or ""),
            issuer_cn=str(item.get("issuer_ca_id") or ""),
        ))
    return entries
