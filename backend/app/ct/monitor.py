"""CT monitoring: query crt.sh, score candidates, raise alerts for suspicious certs.

Called by the background job or the API's /ct/scan endpoint. Only queries
domains that are in scope. Suspicious certs (score ≥ threshold) are created
as alerts in the SOC pipeline.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from app.ct.crtsh import CertEntry, CTError, query_crtsh
from app.ct.fuzzy import is_suspicious, score_domain
from app.models import Severity
from app.scope import Scope


_THRESHOLD = 0.60


def _all_names(entry: CertEntry) -> list[str]:
    """Extract all domain names from a cert entry."""
    names = set()
    if entry.common_name:
        names.add(entry.common_name.lstrip("*.").lower())
    for line in entry.name_value.splitlines():
        name = line.strip().lstrip("*.").lower()
        if name and "." in name:
            names.add(name)
    return list(names)


def scan_domain(domain: str, owned_domains: list[str], scope: Scope) -> list[dict]:
    """Query CT for domain, score candidates, return list of finding dicts."""
    try:
        certs = query_crtsh(domain, scope)
    except CTError as exc:
        return [{"error": str(exc), "domain": domain}]

    findings: list[dict] = []
    for cert in certs:
        for name in _all_names(cert):
            # Skip the exact owned domain
            if name == domain or name == f"www.{domain}":
                continue
            suspicious, score, matched = is_suspicious(name, owned_domains, _THRESHOLD)
            if not suspicious:
                continue
            sev = Severity.high if score >= 0.85 else Severity.medium
            findings.append({
                "source_ip": None,
                "dest_ip": None,
                "dest_port": None,
                "protocol": None,
                "event_time": (cert.logged_at or datetime.now(timezone.utc)).isoformat(),
                "severity": sev.value,
                "title": f"CT: suspicious certificate for {name} (score {score:.2f} vs {matched})",
                "description": (
                    f"Certificate Transparency log reports a new cert for domain '{name}' "
                    f"which closely resembles owned domain '{matched}' (score {score:.2f}). "
                    f"Cert ID: {cert.cert_id}. Issuer: {cert.issuer_cn}."
                ),
                "source": "ct_monitor",
                "external_id": f"crt.sh:{cert.cert_id}:{name}",
                "mitre_techniques": ["T1583.001"],  # Acquire Infrastructure: Domains
                "raw": {
                    "cert_id": cert.cert_id,
                    "candidate_domain": name,
                    "matched_domain": matched,
                    "score": score,
                    "not_before": cert.not_before.isoformat() if cert.not_before else None,
                    "not_after": cert.not_after.isoformat() if cert.not_after else None,
                    "issuer_cn": cert.issuer_cn,
                },
            })
    return findings
