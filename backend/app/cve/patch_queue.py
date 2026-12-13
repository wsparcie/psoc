"""Vulnerability patching priority queue.

Combines CVSS base score, KEV flag, EPSS score, and asset criticality tier
to produce a ranked list of CVEs to patch.

Priority score formula (0–100):
  base = cvss_score * 10         (0–100)
  kev_bonus = 30 if is_kev else 0
  epss_bonus = epss_score * 20   (0–20)
  criticality_bonus:
    critical asset = 10, high = 7, medium = 4, low = 1
  total = min(100, base + kev_bonus + epss_bonus + criticality_bonus)

Asset criticality comes from Asset.criticality column if present,
else defaults to "medium".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Cve
try:
    from app.models import AssetCve
except ImportError:
    AssetCve = None  # type: ignore


@dataclass
class PatchEntry:
    cve_id: str
    asset_id: int | None
    asset_name: str | None
    cvss_score: float | None
    is_kev: bool
    epss_score: float | None
    asset_criticality: str
    priority_score: float
    kev_due_date: str | None


_CRITICALITY_BONUS = {"critical": 10, "high": 7, "medium": 4, "low": 1}


def _priority(cvss: float | None, is_kev: bool, epss: float | None, criticality: str) -> float:
    base = (cvss or 0) * 10
    kev_bonus = 30 if is_kev else 0
    epss_bonus = (epss or 0) * 20
    crit_bonus = _CRITICALITY_BONUS.get(criticality, 4)
    return min(100.0, round(base + kev_bonus + epss_bonus + crit_bonus, 1))


def build_patch_queue(session: Session, limit: int = 200) -> list[PatchEntry]:
    """Return CVEs ranked by patching priority."""
    # Join CVEs with asset-cve mappings if available
    cves = session.execute(
        select(Cve).where(Cve.severity.in_(["critical", "high", "medium"]))
        .order_by(Cve.cvss_score.desc().nulls_last())
        .limit(limit * 2)
    ).scalars().all()

    # Try to get asset-cve associations
    try:
        asset_cves = session.execute(select(AssetCve)).scalars().all()
        cve_to_assets: dict[str, list] = {}
        for ac in asset_cves:
            cve_to_assets.setdefault(ac.cve_id, []).append(ac)
    except Exception:
        cve_to_assets = {}

    entries: list[PatchEntry] = []
    seen: set[str] = set()

    for cve in cves:
        asset_links = cve_to_assets.get(cve.cve_id, [None])
        for link in asset_links:
            asset_id = getattr(link, "asset_id", None) if link else None
            asset_name = None
            criticality = "medium"
            if link and asset_id:
                try:
                    from app.models import Asset
                    asset = session.get(Asset, asset_id)
                    if asset:
                        asset_name = asset.host or asset.ip
                        criticality = getattr(asset, "criticality", "medium") or "medium"
                except Exception:
                    pass

            key = f"{cve.cve_id}:{asset_id}"
            if key in seen:
                continue
            seen.add(key)

            score = _priority(cve.cvss_score, cve.kev or False, cve.epss, criticality)
            entries.append(PatchEntry(
                cve_id=cve.cve_id,
                asset_id=asset_id,
                asset_name=asset_name,
                cvss_score=cve.cvss_score,
                is_kev=cve.kev or False,
                epss_score=cve.epss,
                asset_criticality=criticality,
                priority_score=score,
                kev_due_date=cve.kev_due_date,
            ))
            if len(entries) >= limit:
                break
        if len(entries) >= limit:
            break

    return sorted(entries, key=lambda e: e.priority_score, reverse=True)
