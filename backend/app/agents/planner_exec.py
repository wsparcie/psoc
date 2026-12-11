"""Executor used by the planner loop: run one approved tool and summarise it.

It reuses the normal job enqueue/run path (so scope is checked twice and output
is parsed into assets/findings) and returns a short observation for the next
planning step instead of raw, untrusted output.
"""

from sqlalchemy import select

from app.jobs.runner import Runner, SubprocessRunner
from app.jobs.service import UnknownTool, enqueue, run_job
from app.jobs.tools import ToolPreconditionError, ToolSpec, default_tools
from app.models import Asset, Finding, Job
from app.scope import OutOfScope


def make_planner_executor(
    session_factory,
    *,
    runner: Runner | None = None,
    tools: dict[str, ToolSpec] | None = None,
):
    tools = tools if tools is not None else default_tools()
    runner = runner if runner is not None else SubprocessRunner()

    def execute(tool: str, target: str) -> str:
        with session_factory() as session:
            before_assets = set(session.execute(select(Asset.id)).scalars())
            before_findings = set(session.execute(select(Finding.id)).scalars())
            try:
                job = enqueue(session, tool=tool, target=target, tools=tools)
            except (OutOfScope, UnknownTool, ToolPreconditionError) as exc:
                return f"refused: {exc}"
            job_id = job.id

        run_job(session_factory, job_id, runner=runner, tools=tools)

        with session_factory() as session:
            job = session.get(Job, job_id)
            status = job.status.value if job else "unknown"
            error = job.error if job else None

            asset_stmt = select(Asset)
            if before_assets:
                asset_stmt = asset_stmt.where(Asset.id.notin_(before_assets))
            new_assets = session.execute(asset_stmt.order_by(Asset.id)).scalars().all()

            finding_stmt = select(Finding)
            if before_findings:
                finding_stmt = finding_stmt.where(Finding.id.notin_(before_findings))
            new_findings = (
                session.execute(finding_stmt.order_by(Finding.id)).scalars().all()
            )

        parts = [f"{tool} on {target}: {status}"]
        if error:
            parts.append(f"error: {error}")
        if new_assets:
            sample = ", ".join(f"{a.kind.value}:{a.value}" for a in new_assets[:15])
            parts.append(f"{len(new_assets)} new asset(s): {sample}")
        if new_findings:
            sample = "; ".join(f.title for f in new_findings[:10])
            parts.append(f"{len(new_findings)} new finding(s): {sample}")
        if not new_assets and not new_findings:
            parts.append("no new assets or findings")
        return "\n".join(parts)

    return execute
