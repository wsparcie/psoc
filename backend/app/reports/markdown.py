"""Render findings to Markdown. Output is plain text, never HTML."""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, FindingStatus, Severity


def _counts(findings: list[Finding]):
    by_severity = {item.value: 0 for item in Severity}
    by_status = {item.value: 0 for item in FindingStatus}
    for finding in findings:
        by_severity[finding.severity.value] += 1
        by_status[finding.status.value] += 1
    return by_severity, by_status


def build_markdown(session: Session) -> str:
    findings = session.execute(select(Finding).order_by(Finding.id)).scalars().all()
    by_severity, by_status = _counts(findings)

    lines = [
        "# soc-center findings report",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Summary",
        "",
        f"Total findings: {len(findings)}",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for item in Severity:
        lines.append(f"| {item.value} | {by_severity[item.value]} |")

    lines += ["", "| Status | Count |", "| --- | --- |"]
    for item in FindingStatus:
        lines.append(f"| {item.value} | {by_status[item.value]} |")

    lines += ["", "## Findings"]
    for finding in findings:
        lines += ["", f"### {finding.title}", ""]
        lines.append(f"- ID: {finding.id}")
        lines.append(f"- Severity: {finding.severity.value}")
        lines.append(f"- Status: {finding.status.value}")
        if finding.cve:
            lines.append(f"- CVE: {finding.cve}")
        if finding.kev:
            lines.append("- KEV: yes")
        if finding.asset is not None:
            lines.append(
                f"- Asset: {finding.asset.kind.value}: {finding.asset.value}"
            )
        if finding.location:
            lines.append(f"- Location: {finding.location}")
        if finding.reproduction:
            lines.append(f"- Reproduction: {finding.reproduction}")
        if finding.impact:
            lines.append(f"- Impact: {finding.impact}")
        if finding.remediation:
            lines.append(f"- Remediation: {finding.remediation}")

    return "\n".join(lines) + "\n"
