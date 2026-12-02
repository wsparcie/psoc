"""Binary analysis import: capa rules and YARA matches.

Actual Ghidra/capa/YARA execution belongs in an isolated container with no
network. Here we (a) build a Ghidra headless argv list and (b) import recorded
results into findings. Nothing is executed by the API.
"""

from sqlalchemy.orm import Session

from app.findings_store import make_fingerprint, upsert_finding
from app.models import Severity


def ghidra_argv(
    project_dir: str, binary_path: str, script: str = "ExportFunctions.java"
) -> list[str]:
    """argv for Ghidra headless; run this only inside a no-network container."""
    return [
        "/opt/ghidra/support/analyzeHeadless",
        project_dir,
        "soc",
        "-import",
        binary_path,
        "-postScript",
        script,
        "-deleteProject",
    ]


def _severity(value) -> Severity:
    if isinstance(value, str):
        return Severity.__members__.get(value.lower(), Severity.info)
    return Severity.info


def _attack_ids(meta: dict) -> list[str]:
    ids = []
    for key in ("attack", "att&ck"):
        entries = meta.get(key) or []
        for entry in entries:
            if isinstance(entry, str):
                ids.append(entry)
            elif isinstance(entry, dict):
                value = entry.get("id") or entry.get("technique")
                if value:
                    ids.append(str(value))
    return ids


def import_capa(session: Session, report: dict) -> int:
    rules = report.get("rules") or {}
    count = 0
    for name, rule in rules.items():
        meta = (rule or {}).get("meta") or {}
        attacks = _attack_ids(meta)
        upsert_finding(
            session,
            fingerprint=make_fingerprint("capa", name),
            title=str(name),
            severity=_severity(meta.get("severity")),
            location=meta.get("namespace"),
            reproduction=", ".join(attacks) if attacks else None,
            remediation=meta.get("description"),
        )
        count += 1
    session.commit()
    return count


def import_yara(session: Session, matches: list[dict]) -> int:
    count = 0
    for match in matches:
        rule = match.get("rule") or match.get("name")
        if not rule:
            continue
        meta = match.get("meta") or {}
        tags = [str(t) for t in (match.get("tags") or [])]
        severity = _severity(meta.get("severity"))
        if severity == Severity.info and "malware" in [t.lower() for t in tags]:
            severity = Severity.high
        upsert_finding(
            session,
            fingerprint=make_fingerprint("yara", str(rule)),
            title=str(rule),
            severity=severity,
            location=meta.get("file"),
            reproduction=", ".join(tags) if tags else None,
            remediation=meta.get("description"),
        )
        count += 1
    session.commit()
    return count
