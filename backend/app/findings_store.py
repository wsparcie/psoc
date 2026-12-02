"""Shared finding upsert with deduplication and reopen-on-seen-again."""

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, Finding, FindingHistory, FindingStatus, Severity


def make_fingerprint(*parts: str | None) -> str:
    joined = "\x00".join(part or "" for part in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def upsert_finding(
    session: Session,
    *,
    fingerprint: str,
    title: str,
    severity: Severity,
    asset: Asset | None = None,
    cve: str | None = None,
    epss: float | None = None,
    kev: bool = False,
    location: str | None = None,
    reproduction: str | None = None,
    impact: str | None = None,
    remediation: str | None = None,
) -> tuple[Finding, bool, bool]:
    """Insert or update a finding. Returns (finding, created, reopened)."""
    existing = session.execute(
        select(Finding).where(Finding.fingerprint == fingerprint)
    ).scalar_one_or_none()

    if existing is None:
        finding = Finding(
            fingerprint=fingerprint,
            status=FindingStatus.new,
            asset=asset,
            title=title,
            severity=severity,
            cve=cve,
            epss=epss,
            kev=kev,
            location=location,
            reproduction=reproduction,
            impact=impact,
            remediation=remediation,
        )
        finding.history.append(
            FindingHistory(old_status=None, new_status=FindingStatus.new)
        )
        session.add(finding)
        return finding, True, False

    was_fixed = existing.status == FindingStatus.fixed
    if asset is not None:
        existing.asset = asset
    existing.title = title
    existing.severity = severity
    existing.cve = cve
    existing.epss = epss
    existing.kev = kev
    existing.location = location
    existing.reproduction = reproduction
    existing.impact = impact
    existing.remediation = remediation
    if was_fixed:
        existing.status = FindingStatus.reopened
        existing.history.append(
            FindingHistory(
                old_status=FindingStatus.fixed, new_status=FindingStatus.reopened
            )
        )
    return existing, False, was_fixed
