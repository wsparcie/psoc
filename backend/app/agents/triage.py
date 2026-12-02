"""Triage/explanation agent: produce a draft for a human to accept."""

import json

from sqlalchemy.orm import Session

from app.models import Finding, FindingDraft

SYSTEM = (
    "You are a security analyst. Reply with strict JSON only, using the keys "
    "impact, reproduction and remediation. Be concrete and never include "
    "secrets, credentials or instructions to attack anything."
)


def _parse(content: str) -> dict:
    text = content.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            data = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            return data
    return {"impact": text or None, "reproduction": None, "remediation": None}


def triage_finding(session: Session, finding: Finding, client) -> FindingDraft:
    messages = [
        {"role": "system", "content": SYSTEM},
        {
            "role": "user",
            "content": (
                f"Title: {finding.title}\n"
                f"Severity: {finding.severity.value}\n"
                f"Location: {finding.location or 'unknown'}\n"
                f"CVE: {finding.cve or 'none'}\n"
                f"Existing notes: {finding.reproduction or ''}"
            ),
        },
    ]
    response = client.complete("triage", messages)
    data = _parse(response.content)
    draft = FindingDraft(
        finding_id=finding.id,
        impact=data.get("impact"),
        reproduction=data.get("reproduction"),
        remediation=data.get("remediation"),
        model=response.model,
    )
    session.add(draft)
    session.commit()
    session.refresh(draft)
    return draft
