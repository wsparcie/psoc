"""Scanner tool registrations and output parsers.

Parsers never trust tool output: every discovered name is re-checked against the
current scope before it is stored as a scannable asset.
"""

import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.jobs.tools import ToolSpec
from app.models import Asset, AssetKind, Job, utcnow
from app.scope import OutOfScope
from app.scope_store import policy_from_session


def _upsert_asset(session: Session, kind: AssetKind, value: str) -> Asset:
    asset = session.execute(
        select(Asset).where(Asset.kind == kind, Asset.value == value)
    ).scalar_one_or_none()
    if asset is None:
        asset = Asset(kind=kind, value=value)
        session.add(asset)
    else:
        asset.last_seen = utcnow()
    return asset


def store_in_scope(session: Session, pairs) -> list[str]:
    """Store (kind, value) pairs only when the current scope allows them."""
    policy = policy_from_session(session)
    seen: set[tuple[AssetKind, str]] = set()
    stored: list[str] = []
    for kind, value in pairs:
        value = value.strip()
        if not value:
            continue
        try:
            host = policy.check(value)
        except OutOfScope:
            continue
        key = (kind, host)
        if key in seen:
            continue
        seen.add(key)
        _upsert_asset(session, kind, host)
        stored.append(host)
    session.commit()
    return stored


def _subfinder_parse(session: Session, job: Job, output: str) -> None:
    names = [line.strip() for line in output.splitlines() if line.strip()]
    store_in_scope(session, [(AssetKind.domain, name) for name in names])


def _dnsx_parse(session: Session, job: Job, output: str) -> None:
    pairs = []
    for line in output.splitlines():
        tokens = line.replace("[", " ").replace("]", " ").split()
        if not tokens:
            continue
        pairs.append((AssetKind.host, tokens[0]))
        for token in tokens[1:]:
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            pairs.append((AssetKind.host, token))
    store_in_scope(session, pairs)


def default_tools() -> dict[str, ToolSpec]:
    return {
        "subfinder": ToolSpec(
            name="subfinder",
            argv=lambda job: ["subfinder", "-d", job.target, "-silent"],
            parse=_subfinder_parse,
        ),
        "dnsx": ToolSpec(
            name="dnsx",
            argv=lambda job: ["dnsx", "-silent", "-a", "-resp"],
            parse=_dnsx_parse,
            stdin=lambda job: job.target + "\n",
        ),
    }
