"""Risk score per host from correlated alerts and findings."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Asset, Finding

_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


def _level(score: int) -> str:
    if score >= 30:
        return "critical"
    if score >= 15:
        return "high"
    if score >= 5:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def risk_scores(session: Session) -> list[dict]:
    scores: dict[str, dict] = {}

    def entry(host: str) -> dict:
        return scores.setdefault(
            host, {"host": host, "score": 0, "alerts": 0, "findings": 0}
        )

    for alert in session.execute(select(Alert)).scalars():
        host = alert.host or alert.dest_ip or alert.source_ip
        if alert.asset_id:
            asset = session.get(Asset, alert.asset_id)
            if asset is not None:
                host = asset.value
        if not host:
            continue
        item = entry(host)
        item["score"] += _WEIGHTS.get(alert.severity.value, 0)
        item["alerts"] += 1

    for finding in session.execute(select(Finding)).scalars():
        if not finding.asset_id:
            continue
        asset = session.get(Asset, finding.asset_id)
        if asset is None:
            continue
        weight = _WEIGHTS.get(finding.severity.value, 0)
        if finding.kev:
            weight += 10
        item = entry(asset.value)
        item["score"] += weight
        item["findings"] += 1

    results = []
    for item in scores.values():
        item["level"] = _level(item["score"])
        results.append(item)
    results.sort(key=lambda row: row["score"], reverse=True)
    return results
