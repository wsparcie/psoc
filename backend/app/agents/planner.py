"""Bounded, human-approved planning loop for recon and scanning.

The planner proposes one action at a time from an allow-list of non-destructive
tools. Proposals are validated (tool allow-list + scope) and the LLM is asked to
retry once on malformed output. A short context (assets, findings, risk) is
passed to both the LLM planner and the deterministic fallback so the next step is
informed by what has already been observed. A human approves each step; the
executor is scope-checked and returns an observation that feeds the next
proposal. The loop is capped by ``max_steps``.
"""

import json
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    Asset,
    Finding,
    PlanRun,
    PlanStatus,
    PlanStep,
    Severity,
)
from app.scope import OutOfScope
from app.scope_store import policy_from_session
from app.soc.risk import risk_scores

# Only non-destructive recon/scan tools may be chosen by the planner.
PLANNER_TOOLS = frozenset({"dnsx", "httpx", "naabu", "nmap", "nuclei", "katana"})

MAX_STEPS_LIMIT = 10

SYSTEM = (
    "You are a scoped security testing planner. Choose the single next action "
    "from the allowed tools to progress safely, or stop when enough evidence is "
    "collected. Prefer higher-risk assets and live URLs first. Reply with strict "
    'JSON only: either {"tool": "<tool>", "target": "<target>", "rationale": '
    '"<why>"} or {"done": true, "reason": "<why>"}. Never propose exploitation, '
    "brute force, destructive or out-of-scope actions."
)


class PlanError(ValueError):
    pass


class ApprovalRequired(PermissionError):
    pass


@dataclass
class Proposal:
    tool: str
    target: str
    rationale: str | None = None


def build_context(session: Session, run: PlanRun) -> dict:
    """Summarise observed assets, findings and risk for the planner."""
    assets = (
        session.execute(select(Asset).order_by(Asset.id.desc()).limit(50))
        .scalars()
        .all()
    )
    counts = dict(
        session.execute(
            select(Finding.severity, func.count()).group_by(Finding.severity)
        ).all()
    )
    total = session.execute(select(func.count()).select_from(Finding)).scalar_one()
    kev = session.execute(
        select(func.count()).select_from(Finding).where(Finding.kev.is_(True))
    ).scalar_one()
    return {
        "assets": [
            {"kind": asset.kind.value, "value": asset.value} for asset in assets
        ],
        "findings": {
            "total": total,
            "by_severity": {severity.value: counts.get(severity, 0) for severity in Severity},
            "kev": kev,
        },
        "risk": risk_scores(session)[:5],
    }


class RuleBasedPlanner:
    """Deterministic fallback used when no LLM is configured."""

    order = ("dnsx", "httpx", "naabu", "nmap", "nuclei", "katana")

    def propose(self, run: PlanRun, history: list[PlanStep], context=None) -> Proposal | None:
        used = {step.tool for step in history}
        kinds = {asset.get("kind") for asset in (context or {}).get("assets", [])}
        risk = (context or {}).get("risk") or []

        if "url" in kinds:
            priority = ("httpx", "nuclei", "katana", "naabu", "nmap")
            rationale = "live URLs observed; probe HTTP and vulnerabilities first"
        elif kinds & {"host", "service"}:
            priority = ("nmap", "httpx", "naabu", "nuclei")
            rationale = "hosts/services observed; fingerprint and scan ports first"
        else:
            priority = self.order
            rationale = "start with discovery before deeper tools"
        if risk:
            rationale += f" (top risk host: {risk[0].get('host')})"

        order = priority + tuple(tool for tool in self.order if tool not in priority)
        for tool in order:
            if tool not in used:
                return Proposal(tool=tool, target=run.target, rationale=rationale)
        return None


class LLMPlanner:
    """Ask the configured LLM for the next step, parsed and validated."""

    def __init__(self, client):
        self._client = client

    def propose(self, run: PlanRun, history: list[PlanStep], context=None) -> Proposal | None:
        lines = [f"Target: {run.target}", f"Goal: {run.goal or 'recon and assess'}"]
        lines.append("Allowed tools: " + ", ".join(sorted(PLANNER_TOOLS)))
        if history:
            lines.append("Completed steps and observations:")
            for step in history:
                observation = (step.observation or "")[:600]
                lines.append(f"- {step.tool} {step.target}: {observation}")
        else:
            lines.append("No steps have run yet.")
        if context:
            lines.append("Context JSON: " + json.dumps(context)[:1500])

        messages = [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": "\n".join(lines)},
        ]
        for _attempt in range(2):
            response = self._client.complete("planner", messages)
            proposal = _parse_proposal(response.content)
            if proposal is not None:
                return proposal
            messages = messages + [
                {"role": "assistant", "content": response.content[:1000]},
                {
                    "role": "user",
                    "content": (
                        "Rejected: reply with strict JSON for one allowed tool and "
                        "target, or {\"done\": true}. No prose."
                    ),
                },
            ]
        return None


def _parse_proposal(content: str) -> Proposal | None:
    text = content.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or data.get("done"):
        return None
    tool = str(data.get("tool") or "").strip()
    target = str(data.get("target") or "").strip()
    if tool not in PLANNER_TOOLS or not target:
        return None
    return Proposal(tool=tool, target=target, rationale=data.get("rationale"))


def planner_from_client(client):
    return LLMPlanner(client) if client is not None else RuleBasedPlanner()


def create_run(
    session: Session,
    *,
    target: str,
    goal: str | None,
    max_steps: int,
    planner,
    actor: str = "admin",
) -> PlanRun:
    policy = policy_from_session(session)
    host = policy.check(target)  # raises OutOfScope for callers to translate

    max_steps = max(1, min(int(max_steps), MAX_STEPS_LIMIT))
    run = PlanRun(
        target=host,
        goal=goal,
        max_steps=max_steps,
        status=PlanStatus.planning,
    )
    session.add(run)
    session.flush()
    _append_proposal(session, run, planner, policy)
    session.commit()
    session.refresh(run)
    return run


def approve_step(session: Session, run: PlanRun, step_id: int) -> PlanStep:
    step = session.get(PlanStep, step_id)
    if step is None or step.run_id != run.id:
        raise PlanError("step not found")
    if step.executed:
        raise PlanError("step already executed")
    step.approved = True
    session.commit()
    session.refresh(step)
    return step


def advance(session: Session, run: PlanRun, executor, planner) -> PlanRun:
    if run.status in (PlanStatus.completed, PlanStatus.stopped, PlanStatus.failed):
        return run

    pending = next((step for step in reversed(run.steps) if not step.executed), None)
    if pending is None:
        _append_proposal(session, run, planner, policy_from_session(session))
        session.commit()
        session.refresh(run)
        return run
    if not pending.approved:
        raise ApprovalRequired("step requires approval")
    if pending.tool not in PLANNER_TOOLS:
        raise PlanError(f"tool not allowed: {pending.tool}")

    run.status = PlanStatus.planning
    session.commit()

    observation = executor(pending.tool, pending.target) or ""
    pending.executed = True
    pending.observation = str(observation)[:4000]
    session.flush()

    executed = [step for step in run.steps if step.executed]
    if len(executed) >= run.max_steps:
        run.status = PlanStatus.completed
    else:
        _append_proposal(session, run, planner, policy_from_session(session))
    session.commit()
    session.refresh(run)
    return run


def stop(session: Session, run: PlanRun) -> PlanRun:
    if run.status not in (PlanStatus.completed, PlanStatus.stopped):
        run.status = PlanStatus.stopped
        session.commit()
        session.refresh(run)
    return run


def _append_proposal(session: Session, run: PlanRun, planner, policy) -> None:
    history = [step for step in run.steps if step.executed]
    context = build_context(session, run)
    proposal = planner.propose(run, history, context)
    if proposal is None:
        run.status = PlanStatus.completed
        return
    if proposal.tool not in PLANNER_TOOLS:
        run.status = PlanStatus.completed
        return
    target = proposal.target
    try:
        target = policy.check(target)
    except OutOfScope:
        # Never propose an out-of-scope target; fall back to the seed if allowed.
        try:
            target = policy.check(run.target)
        except OutOfScope:
            run.status = PlanStatus.completed
            return
    step = PlanStep(
        run_id=run.id,
        position=len(run.steps),
        tool=proposal.tool,
        target=target,
        rationale=proposal.rationale,
    )
    session.add(step)
    run.status = PlanStatus.awaiting_approval
