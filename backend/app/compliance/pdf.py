"""Generate a compliance incident report PDF using ReportLab."""

from __future__ import annotations

import io
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors


def _fmt(dt: datetime | None) -> str:
    if dt is None:
        return "N/A"
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def render_pdf(report: dict) -> bytes:
    """Render a compliance incident report dict to PDF bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )
    styles = getSampleStyleSheet()
    story = []

    regulation = report.get("regulation", "").upper()
    story.append(Paragraph(f"{regulation} Incident Notification Report", styles["h1"]))
    story.append(Spacer(1, 0.4 * cm))

    meta = [
        ["Report ID", str(report.get("id", ""))],
        ["Status", report.get("status", "").capitalize()],
        ["Regulation", regulation],
        ["Severity", report.get("severity", "")],
        ["Incident detected at", _fmt(report.get("incident_at"))],
        ["Created at", _fmt(report.get("created_at"))],
        ["Created by", report.get("created_by", "")],
    ]
    if report.get("submitted_at"):
        meta.append(["Submitted at", _fmt(report.get("submitted_at"))])
    if report.get("closed_at"):
        meta.append(["Closed at", _fmt(report.get("closed_at"))])

    tbl = Table(meta, colWidths=[5 * cm, 10 * cm])
    tbl.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 0.6 * cm))

    deadlines = report.get("deadlines", {})
    if deadlines:
        story.append(Paragraph("Notification Deadlines", styles["h2"]))
        dl_data = [["Milestone", "Deadline"]] + [
            [k.replace("_", " ").title(), _fmt(v) if isinstance(v, datetime) else str(v or "ASAP")]
            for k, v in deadlines.items()
        ]
        dl_tbl = Table(dl_data, colWidths=[8 * cm, 7 * cm])
        dl_tbl.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
        ]))
        story.append(dl_tbl)
        story.append(Spacer(1, 0.6 * cm))

    for field, label in [
        ("title", "Incident Title"),
        ("description", "Description"),
        ("affected_systems", "Affected Systems"),
        ("root_cause", "Root Cause"),
        ("impact", "Impact Assessment"),
        ("containment_actions", "Containment Actions"),
        ("lessons_learned", "Lessons Learned"),
    ]:
        value = report.get(field)
        if value:
            story.append(Paragraph(label, styles["h2"]))
            story.append(Paragraph(str(value).replace("\n", "<br/>"), styles["Normal"]))
            story.append(Spacer(1, 0.4 * cm))

    doc.build(story)
    return buf.getvalue()
