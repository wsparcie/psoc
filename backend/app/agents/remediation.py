"""Remediation agent: open a patch as a pull request, never merge it.

Merging is a human/CI decision. Retesting is only allowed after the caller marks
the remediation merged.
"""

from sqlalchemy.orm import Session

from app.models import Finding, Remediation
from app.scope_store import policy_from_session


class RemediationError(ValueError):
    pass


def create_remediation(
    session: Session, finding: Finding, vcs, *, patch: str, title: str | None = None
) -> Remediation:
    branch = f"remediation/{finding.fingerprint[:12]}"
    pr_url = vcs.open_pull_request(
        branch=branch,
        title=title or f"Fix: {finding.title}",
        patch=patch,
    )
    remediation = Remediation(
        finding_id=finding.id,
        branch=branch,
        pr_url=pr_url,
        patch=patch,
        status="pr_open",
    )
    session.add(remediation)
    session.commit()
    session.refresh(remediation)
    return remediation


def mark_merged(session: Session, remediation: Remediation) -> Remediation:
    remediation.status = "merged"
    session.commit()
    session.refresh(remediation)
    return remediation


def retest(session: Session, remediation: Remediation, executor) -> Remediation:
    if remediation.status != "merged":
        raise RemediationError("remediation is not merged")

    finding = session.get(Finding, remediation.finding_id)
    target = finding.asset.value if finding and finding.asset else None
    if not target:
        raise RemediationError("no retest target")

    policy_from_session(session).check(target)
    executor("nuclei", target)
    remediation.status = "retested"
    remediation.retest_result = "executed"
    session.commit()
    session.refresh(remediation)
    return remediation
