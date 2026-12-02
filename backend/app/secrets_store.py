"""Store discovered secrets as a hash plus a masked preview only."""

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, Secret, utcnow


def mask(value: str) -> str:
    """Return a short, non-reversible-ish preview: first 4 chars + asterisks."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:4] + "*" * 8


def store_secret(
    session: Session,
    *,
    raw: str,
    service: str,
    location: str | None = None,
    asset: Asset | None = None,
) -> Secret:
    fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    existing = session.execute(
        select(Secret).where(Secret.fingerprint == fingerprint)
    ).scalar_one_or_none()
    if existing is not None:
        existing.last_seen = utcnow()
        if service:
            existing.service = service[:128]
        if location:
            existing.location = location
        if asset is not None:
            existing.asset_id = asset.id
        return existing

    secret = Secret(
        fingerprint=fingerprint,
        service=(service or "unknown")[:128],
        preview=mask(raw)[:64],
        location=location,
        asset_id=asset.id if asset is not None else None,
    )
    session.add(secret)
    return secret
