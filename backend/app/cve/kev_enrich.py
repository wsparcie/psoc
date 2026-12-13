"""CISA KEV + EPSS live enrichment and VULN-02 alert generation.

Provides TTL-cached fetch of KEV catalogue and EPSS scores.
kev_check(cve_ids) returns enrichment for a list of CVE IDs.
vuln02_alerts(asset, cve_ids) generates VULN-02 alert dicts.
"""

from __future__ import annotations

import csv
import io
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
_TTL = 3600  # 1 hour
_TIMEOUT = 20.0

_lock = threading.Lock()
_kev_cache: dict[str, Any] = {}
_kev_fetched_at: float = 0.0
_epss_cache: dict[str, float] = {}
_epss_fetched_at: float = 0.0


@dataclass
class CveEnrichment:
    cve_id: str
    is_kev: bool = False
    kev_due_date: str | None = None
    kev_vendor: str | None = None
    kev_product: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None


def _fetch_kev() -> dict[str, dict]:
    """Fetch and parse KEV catalogue. Returns {cve_id: {...}} dict."""
    resp = httpx.get(KEV_URL, timeout=_TIMEOUT, follow_redirects=True)
    resp.raise_for_status()
    data = resp.json()
    result: dict[str, dict] = {}
    for vuln in data.get("vulnerabilities", []):
        cid = vuln.get("cveID", "")
        if cid:
            result[cid] = {
                "due_date": vuln.get("dueDate"),
                "vendor": vuln.get("vendorProject"),
                "product": vuln.get("product"),
            }
    return result


def _fetch_epss(cve_ids: list[str]) -> dict[str, float]:
    """Fetch EPSS scores for a list of CVE IDs. Returns {cve_id: score}."""
    if not cve_ids:
        return {}
    # FIRST EPSS API: batch up to 100
    result: dict[str, float] = {}
    for i in range(0, len(cve_ids), 100):
        batch = cve_ids[i:i + 100]
        params = {"cve": ",".join(batch)}
        try:
            resp = httpx.get(EPSS_URL, params=params, timeout=_TIMEOUT)
            resp.raise_for_status()
            for item in resp.json().get("data", []):
                cid = item.get("cve")
                score = item.get("epss")
                if cid and score is not None:
                    result[cid] = float(score)
        except Exception:
            pass
    return result


def _get_kev() -> dict[str, dict]:
    global _kev_cache, _kev_fetched_at
    with _lock:
        if time.time() - _kev_fetched_at > _TTL:
            _kev_cache = _fetch_kev()
            _kev_fetched_at = time.time()
        return _kev_cache


def clear_cache() -> None:
    global _kev_cache, _kev_fetched_at, _epss_cache, _epss_fetched_at
    with _lock:
        _kev_cache = {}
        _kev_fetched_at = 0.0
        _epss_cache = {}
        _epss_fetched_at = 0.0


def kev_check(cve_ids: list[str]) -> list[CveEnrichment]:
    """Return enrichment for each CVE ID. Uses TTL cache for KEV, live for EPSS."""
    kev = _get_kev()
    epss = _fetch_epss(cve_ids)
    result = []
    for cid in cve_ids:
        kev_data = kev.get(cid)
        score = epss.get(cid)
        result.append(CveEnrichment(
            cve_id=cid,
            is_kev=kev_data is not None,
            kev_due_date=kev_data.get("due_date") if kev_data else None,
            kev_vendor=kev_data.get("vendor") if kev_data else None,
            kev_product=kev_data.get("product") if kev_data else None,
            epss_score=score,
        ))
    return result


def vuln02_alerts(asset_value: str, kev_cves: list[CveEnrichment]) -> list[dict]:
    """Generate VULN-02 alert dicts for an asset with KEV CVEs."""
    from datetime import datetime, timezone
    from app.models import Severity
    alerts = []
    for cve in kev_cves:
        if not cve.is_kev:
            continue
        alerts.append({
            "source_ip": None,
            "dest_ip": asset_value,
            "dest_port": None,
            "protocol": None,
            "event_time": datetime.now(timezone.utc).isoformat(),
            "severity": Severity.high.value,
            "title": f"VULN-02: {cve.cve_id} (KEV) on {asset_value}",
            "description": (
                f"{cve.cve_id} is in the CISA Known Exploited Vulnerabilities catalogue "
                f"({cve.kev_vendor} / {cve.kev_product}). "
                f"CISA due date: {cve.kev_due_date or 'N/A'}. "
                f"EPSS score: {cve.epss_score:.4f}" if cve.epss_score else f"EPSS: N/A"
            ),
            "source": "kev",
            "external_id": f"vuln02:{asset_value}:{cve.cve_id}",
            "mitre_techniques": ["T1190"],  # Exploit Public-Facing Application
            "raw": {
                "cve_id": cve.cve_id,
                "is_kev": True,
                "kev_due_date": cve.kev_due_date,
                "epss_score": cve.epss_score,
                "asset": asset_value,
            },
        })
    return alerts
