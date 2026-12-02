"""Import Active Directory analysis results (BloodHound and PingCastle).

Import only: no LDAP or network connection is made here.
"""

from sqlalchemy.orm import Session

from app.findings_store import make_fingerprint, upsert_finding
from app.models import Severity


def _severity(value) -> Severity:
    if isinstance(value, str):
        return Severity.__members__.get(value.lower(), Severity.info)
    try:
        score = float(value)
    except (TypeError, ValueError):
        return Severity.info
    if score >= 80:
        return Severity.critical
    if score >= 50:
        return Severity.high
    if score >= 20:
        return Severity.medium
    if score > 0:
        return Severity.low
    return Severity.info


def import_bloodhound(session: Session, nodes: list[dict]) -> int:
    count = 0
    for node in nodes:
        props = node.get("Properties") or node.get("properties") or {}
        name = props.get("name") or node.get("name") or node.get("ObjectIdentifier")
        if not name:
            continue
        risks = []
        if props.get("admincount"):
            risks.append(("AD: privileged account (adminCount)", Severity.high))
        if props.get("hasspn"):
            risks.append(("AD: Kerberoastable account (SPN)", Severity.high))
        if props.get("enabled") is False:
            risks.append(("AD: disabled account still present", Severity.low))
        for title, severity in risks:
            upsert_finding(
                session,
                fingerprint=make_fingerprint("bloodhound", title, str(name)),
                title=title,
                severity=severity,
                location=str(name),
            )
            count += 1
    session.commit()
    return count


def import_pingcastle(session: Session, rules: list[dict]) -> int:
    count = 0
    for rule in rules:
        name = rule.get("name") or rule.get("rule")
        if not name:
            continue
        upsert_finding(
            session,
            fingerprint=make_fingerprint("pingcastle", str(name)),
            title=str(name),
            severity=_severity(rule.get("severity") or rule.get("level")),
            location=rule.get("domain"),
            remediation=rule.get("description"),
        )
        count += 1
    session.commit()
    return count
