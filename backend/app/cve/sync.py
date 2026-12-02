"""Parse and merge CVE data from NVD, CISA KEV and EPSS.

Parsing is pure so it can be tested with recorded payloads; no network access
happens here.
"""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Cve, Severity, utcnow


def _parse_dt(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _parse_severity(value: str | None) -> Severity | None:
    if not value:
        return None
    return Severity.__members__.get(str(value).lower())


def parse_nvd(payload: dict) -> list[dict]:
    results = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id:
            continue
        description = next(
            (
                d.get("value", "")
                for d in cve.get("descriptions", [])
                if d.get("lang") == "en"
            ),
            "",
        )
        score = None
        severity = None
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                cvss = entries[0].get("cvssData") or {}
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity") or entries[0].get("baseSeverity")
                break
        references = [
            ref.get("url")
            for ref in cve.get("references", [])
            if isinstance(ref, dict) and ref.get("url")
        ]
        results.append(
            {
                "cve_id": cve_id,
                "description": description,
                "cvss_score": score,
                "severity": severity,
                "published": _parse_dt(cve.get("published")),
                "modified": _parse_dt(cve.get("lastModified")),
                "references": references,
            }
        )
    return results


def parse_kev(payload: dict) -> dict[str, str | None]:
    results: dict[str, str | None] = {}
    for item in payload.get("vulnerabilities", []):
        cve_id = item.get("cveID") or item.get("cveId")
        if cve_id:
            results[cve_id] = item.get("dueDate")
    return results


def parse_epss(text: str) -> dict[str, tuple[float, float | None]]:
    results: dict[str, tuple[float, float | None]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("cve,"):
            continue
        parts = line.split(",")
        if len(parts) < 2:
            continue
        cve_id = parts[0].strip()
        if not cve_id:
            continue
        try:
            score = float(parts[1])
        except ValueError:
            continue
        percentile = None
        if len(parts) > 2:
            try:
                percentile = float(parts[2])
            except ValueError:
                percentile = None
        results[cve_id] = (score, percentile)
    return results


def sync(
    session: Session,
    *,
    nvd_payload: dict,
    kev_payload: dict,
    epss_text: str,
) -> dict:
    nvd = {row["cve_id"]: row for row in parse_nvd(nvd_payload)}
    kev = parse_kev(kev_payload)
    epss = parse_epss(epss_text)

    identifiers = set(nvd) | set(kev) | set(epss)
    for cve_id in sorted(identifiers):
        row = session.execute(
            select(Cve).where(Cve.cve_id == cve_id)
        ).scalar_one_or_none()
        if row is None:
            row = Cve(cve_id=cve_id)
            session.add(row)

        data = nvd.get(cve_id)
        if data:
            row.description = data["description"]
            row.cvss_score = data["cvss_score"]
            row.severity = _parse_severity(data["severity"])
            row.published = data["published"]
            row.modified = data["modified"]
            row.references = data["references"]

        row.kev = cve_id in kev
        row.kev_due_date = kev.get(cve_id)
        if cve_id in epss:
            row.epss, row.epss_percentile = epss[cve_id]
        row.updated_at = utcnow()

    session.commit()
    return {
        "total": len(identifiers),
        "nvd": len(nvd),
        "kev": len(kev),
        "epss": len(epss),
    }
