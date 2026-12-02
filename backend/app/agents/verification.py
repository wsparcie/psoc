"""Verification agent: non-destructive, scope-checked steps with per-step approval."""

from sqlalchemy.orm import Session

from app.models import AssetKind, Finding, VerificationRun, VerificationStep
from app.scope import OutOfScope
from app.scope_store import policy_from_session

# Only non-destructive tools may be used for verification.
ALLOWED_TOOLS = frozenset({"httpx", "dnsx", "nmap", "nuclei"})


class ToolNotAllowed(ValueError):
    pass


class ApprovalRequired(PermissionError):
    pass


def propose_steps(finding: Finding) -> list[tuple[str, str]]:
    asset = finding.asset
    if asset is None:
        return []
    if asset.kind == AssetKind.url:
        return [("httpx", asset.value)]
    if asset.kind == AssetKind.domain:
        return [("dnsx", asset.value), ("httpx", asset.value)]
    if asset.kind == AssetKind.host:
        return [("nmap", asset.value), ("httpx", asset.value)]
    if asset.kind == AssetKind.service:
        return [("nmap", asset.value.rsplit(":", 1)[0])]
    return []


def create_run(session: Session, finding: Finding) -> VerificationRun:
    policy = policy_from_session(session)
    run = VerificationRun(finding_id=finding.id)
    session.add(run)
    session.flush()
    for tool, target in propose_steps(finding):
        if tool not in ALLOWED_TOOLS:
            continue
        try:
            policy.check(target)
        except OutOfScope:
            continue
        session.add(VerificationStep(run_id=run.id, tool=tool, target=target))
    session.commit()
    session.refresh(run)
    return run


def approve_step(session: Session, step: VerificationStep) -> VerificationStep:
    step.approved = True
    session.commit()
    session.refresh(step)
    return step


def execute_step(
    session: Session, step: VerificationStep, executor
) -> VerificationStep:
    if step.tool not in ALLOWED_TOOLS:
        raise ToolNotAllowed(step.tool)
    if not step.approved:
        raise ApprovalRequired("verification step requires approval")
    if step.executed:
        return step

    policy_from_session(session).check(step.target)
    executor(step.tool, step.target)
    step.executed = True
    step.result = "executed"
    session.commit()
    session.refresh(step)
    return step
