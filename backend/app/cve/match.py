"""Match CVE library entries to asset technologies and prioritise them.

Matching is a heuristic on the technology name in the CVE description. It only
creates findings; it never executes exploits or contacts anything.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.findings_store import make_fingerprint, upsert_finding
from app.models import Asset, Cve, Severity

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def priority(cve: Cve) -> tuple[float, str]:
    rank = _SEVERITY_RANK.get(
        cve.severity.value if cve.severity else "info", 0
    )
    score = rank * 10.0
    if cve.epss is not None:
        score += float(cve.epss) * 50.0
    if cve.kev:
        score += 100.0

    if score >= 100:
        label = "critical"
    elif score >= 70:
        label = "high"
    elif score >= 40:
        label = "medium"
    else:
        label = "low"
    return round(score, 2), label


def _technology_matches(technology: str, cve: Cve) -> bool:
    text = (cve.description or "").lower()
    token = technology.strip().lower().split()[0] if technology.strip() else ""
    return len(token) >= 3 and token in text


def match_asset(session: Session, asset: Asset, cves: list[Cve]) -> list[dict]:
    results = []
    technologies = [str(t) for t in (asset.technologies or []) if str(t).strip()]
    for technology in technologies:
        for cve in cves:
            if not _technology_matches(technology, cve):
                continue
            score, label = priority(cve)
            severity = (
                Severity.critical
                if cve.kev
                else (cve.severity or Severity.info)
            )
            references = cve.references or []
            finding, created, _reopened = upsert_finding(
                session,
                fingerprint=make_fingerprint(
                    "cve", cve.cve_id, asset.kind.value, asset.value
                ),
                title=f"{cve.cve_id}: {technology}",
                severity=severity,
                asset=asset,
                cve=cve.cve_id,
                epss=cve.epss,
                kev=cve.kev,
                location=asset.value,
                reproduction="\n".join(references) if references else None,
                remediation=(
                    f"Update {technology} to a fixed version. Review the references; "
                    "public exploit code is never executed automatically."
                ),
            )
            results.append(
                {
                    "cve_id": cve.cve_id,
                    "asset": asset.value,
                    "technology": technology,
                    "priority": score,
                    "priority_label": label,
                    "created": created,
                }
            )
    return results


def match_all(session: Session) -> dict:
    cves = session.execute(select(Cve)).scalars().all()
    assets = session.execute(select(Asset)).scalars().all()

    matches = []
    for asset in assets:
        if asset.technologies:
            matches.extend(match_asset(session, asset, cves))
    session.commit()

    by_priority: dict[str, int] = {}
    for match in matches:
        label = match["priority_label"]
        by_priority[label] = by_priority.get(label, 0) + 1

    matches.sort(key=lambda item: item["priority"], reverse=True)
    return {
        "matched": len(matches),
        "by_priority": by_priority,
        "matches": matches,
    }
