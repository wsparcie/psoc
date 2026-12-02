"""Domain -> subdomains -> live hosts -> ports -> nuclei pipeline with a diff.

The pipeline is a thin orchestrator: each stage enqueues and (synchronously, in
the worker) runs one tool, then the next stage reads the assets that stage
produced. An executor is injected so tests never touch real tools or hosts.
"""

from dataclasses import dataclass
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.jobs.runner import Runner, SubprocessRunner
from app.jobs.service import UnknownTool, enqueue, run_job
from app.jobs.tools import ToolPreconditionError, ToolSpec, default_tools
from app.models import Asset, AssetKind, Finding, FindingStatus
from app.scope import OutOfScope

Executor = Callable[[str, str], None]


@dataclass
class PipelineDiff:
    new: list[str]
    reopened: list[str]
    fixed: list[str]

    def as_dict(self) -> dict:
        return {
            "new": self.new,
            "reopened": self.reopened,
            "fixed": self.fixed,
            "counts": {
                "new": len(self.new),
                "reopened": len(self.reopened),
                "fixed": len(self.fixed),
            },
        }


def snapshot(session_factory: sessionmaker[Session]) -> dict[str, FindingStatus]:
    with session_factory() as session:
        return {
            finding.fingerprint: finding.status
            for finding in session.execute(select(Finding)).scalars()
        }


def diff(
    before: dict[str, FindingStatus], after: dict[str, FindingStatus]
) -> PipelineDiff:
    new = [fp for fp in after if fp not in before]
    reopened = [
        fp
        for fp, status in after.items()
        if before.get(fp) == FindingStatus.fixed and status == FindingStatus.reopened
    ]
    fixed = [
        fp
        for fp, status in after.items()
        if fp in before and before[fp] != FindingStatus.fixed and status == FindingStatus.fixed
    ]
    return PipelineDiff(new=sorted(new), reopened=sorted(reopened), fixed=sorted(fixed))


def _asset_values(session_factory: sessionmaker[Session], kind: AssetKind) -> list[str]:
    with session_factory() as session:
        rows = session.execute(select(Asset).where(Asset.kind == kind)).scalars()
        return sorted({row.value for row in rows})


def _service_hosts(session_factory: sessionmaker[Session]) -> list[str]:
    hosts = set()
    for value in _asset_values(session_factory, AssetKind.service):
        host = value.rsplit(":", 1)[0]
        if host:
            hosts.add(host)
    return sorted(hosts)


def run_pipeline(
    session_factory: sessionmaker[Session],
    seed: str,
    executor: Executor,
) -> PipelineDiff:
    before = snapshot(session_factory)

    executor("subfinder", seed)
    for domain in _asset_values(session_factory, AssetKind.domain):
        executor("dnsx", domain)
    for host in _asset_values(session_factory, AssetKind.host):
        executor("httpx", host)
    for host in _asset_values(session_factory, AssetKind.host):
        executor("naabu", host)
    for host in _service_hosts(session_factory):
        executor("nmap", host)
    for url in _asset_values(session_factory, AssetKind.url):
        executor("nuclei", url)
    for host in _asset_values(session_factory, AssetKind.host):
        executor("nuclei", host)

    after = snapshot(session_factory)
    return diff(before, after)


def make_executor(
    session_factory: sessionmaker[Session],
    *,
    runner: Runner | None = None,
    tools: dict[str, ToolSpec] | None = None,
) -> Executor:
    tools = tools if tools is not None else default_tools()
    runner = runner if runner is not None else SubprocessRunner()

    def execute(tool: str, target: str) -> None:
        with session_factory() as session:
            try:
                job = enqueue(session, tool=tool, target=target, tools=tools)
            except (OutOfScope, UnknownTool, ToolPreconditionError):
                return
            job_id = job.id
        run_job(session_factory, job_id, runner=runner, tools=tools)

    return execute
