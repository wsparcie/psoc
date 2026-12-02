"""Render findings to PDF with ReportLab.

All dynamic text is XML-escaped before it reaches Paragraph, so scanned titles or
descriptions cannot inject markup.
"""

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, FindingStatus, Severity
from app.reports.markdown import _counts


def build_pdf(session: Session) -> bytes:
    findings = session.execute(select(Finding).order_by(Finding.id)).scalars().all()
    by_severity, by_status = _counts(findings)

    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title="soc-center findings report")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("soc-center findings report", styles["Title"]),
        Paragraph(f"Total findings: {len(findings)}", styles["Normal"]),
        Spacer(1, 12),
    ]

    severity_rows = [["Severity", "Count"]] + [
        [item.value, str(by_severity[item.value])] for item in Severity
    ]
    status_rows = [["Status", "Count"]] + [
        [item.value, str(by_status[item.value])] for item in FindingStatus
    ]
    for rows in (severity_rows, status_rows):
        table = Table(rows, hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 12))

    for finding in findings:
        story.append(Paragraph(escape(finding.title), styles["Heading2"]))
        meta = f"Severity {finding.severity.value} / Status {finding.status.value}"
        if finding.cve:
            meta += f" / {finding.cve}"
        if finding.kev:
            meta += " / KEV"
        story.append(Paragraph(escape(meta), styles["Normal"]))
        if finding.location:
            story.append(Paragraph(f"Location: {escape(finding.location)}", styles["Normal"]))
        if finding.asset is not None:
            asset = f"{finding.asset.kind.value}: {finding.asset.value}"
            story.append(Paragraph(f"Asset: {escape(asset)}", styles["Normal"]))
        for label, value in (
            ("Reproduction", finding.reproduction),
            ("Impact", finding.impact),
            ("Remediation", finding.remediation),
        ):
            if value:
                story.append(
                    Paragraph(f"{label}: {escape(value)}", styles["Normal"])
                )
        story.append(Spacer(1, 10))

    document.build(story)
    return buffer.getvalue()
