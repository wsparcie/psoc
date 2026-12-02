"""Job lifecycle: scope-checked enqueue, cancel, and worker execution."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session, sessionmaker

from app.audit import write_audit
from app.jobs.runner import CommandTimeout, Runner, SubprocessRunner
from app.jobs.tools import ToolPreconditionError, ToolSpec, default_tools
from app.models import Job, JobLog, ScanStatus
from app.scope import OutOfScope
from app.scope_store import policy_from_session

TERMINAL = {ScanStatus.completed, ScanStatus.failed, ScanStatus.cancelled}


class UnknownTool(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _log(session: Session, job: Job, stream: str, message: str) -> None:
    session.add(JobLog(job_id=job.id, stream=stream, message=message))
    session.commit()


def _log_via_factory(session_factory, job_id: int, stream: str, message: str) -> None:
    """Write a log line from its own session (safe to call from reader threads)."""
    with session_factory() as session:
        session.add(JobLog(job_id=job_id, stream=stream, message=message))
        session.commit()


def enqueue(
    session: Session,
    *,
    tool: str,
    target: str,
    params: dict | None = None,
    timeout_seconds: int = 300,
    actor: str = "admin",
    ip: str | None = None,
    tools: dict[str, ToolSpec] | None = None,
) -> Job:
    """Create a queued job, but only for an in-scope target.

    Scope is checked here (before enqueue) and again in the worker, so a scope
    change between enqueue and execution still blocks a now-out-of-scope job.
    """
    tools = tools if tools is not None else default_tools()
    spec = tools.get(tool)
    if spec is None:
        raise UnknownTool(tool)

    if spec.requires_scope:
        try:
            host = policy_from_session(session).check(target)
        except OutOfScope:
            write_audit(
                session,
                "job.enqueue.denied",
                actor,
                target=target,
                detail={"tool": tool},
                ip=ip,
            )
            session.commit()
            raise
    else:
        host = target.strip()
        if not host:
            raise UnknownTool(tool)

    job = Job(
        tool=tool,
        target=host,
        params=params or {},
        status=ScanStatus.pending,
        timeout_seconds=timeout_seconds,
    )
    if spec.precondition is not None:
        try:
            spec.precondition(session, job)
        except ToolPreconditionError as exc:
            write_audit(
                session,
                "job.enqueue.refused",
                actor,
                target=host,
                detail={"tool": tool, "reason": str(exc)},
                ip=ip,
            )
            session.commit()
            raise
    session.add(job)
    write_audit(
        session, "job.enqueue", actor, target=host, detail={"tool": tool}, ip=ip
    )
    session.commit()
    session.refresh(job)
    return job


def cancel(session: Session, job_id: int, *, actor: str, ip: str | None = None) -> Job | None:
    job = session.get(Job, job_id)
    if job is None:
        return None
    if job.status == ScanStatus.pending:
        job.status = ScanStatus.cancelled
        job.finished_at = _now()
    elif job.status == ScanStatus.running:
        job.cancel_requested = True
    write_audit(
        session, "job.cancel", actor, target=job.target, detail={"id": job.id}, ip=ip
    )
    session.commit()
    session.refresh(job)
    return job


def run_job(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    runner: Runner | None = None,
    tools: dict[str, ToolSpec] | None = None,
) -> Job | None:
    """Execute a queued job in the worker: scope re-check, then run the tool."""
    runner = runner if runner is not None else SubprocessRunner()
    tools = tools if tools is not None else default_tools()

    with session_factory() as session:
        job = session.get(Job, job_id)
        if job is None or job.status in TERMINAL:
            return job

        spec = tools.get(job.tool)
        if spec is None:
            job.status = ScanStatus.failed
            job.error = "unknown tool"
            job.finished_at = _now()
            session.commit()
            return job

        if spec.requires_scope:
            try:
                policy_from_session(session).check(job.target)
            except OutOfScope:
                job.status = ScanStatus.cancelled
                job.error = "target out of scope"
                job.finished_at = _now()
                _log(session, job, "info", "refused: target out of scope")
                write_audit(
                    session,
                    "job.refused",
                    "worker",
                    target=job.target,
                    detail={"id": job.id, "tool": job.tool},
                )
                session.commit()
                return job

        if spec.precondition is not None:
            try:
                spec.precondition(session, job)
            except ToolPreconditionError as exc:
                job.status = ScanStatus.cancelled
                job.error = str(exc)
                job.finished_at = _now()
                _log(session, job, "info", f"refused: {exc}")
                session.commit()
                return job

        job.status = ScanStatus.running
        job.started_at = _now()
        session.commit()
        if spec.redact_logs:
            _log(session, job, "info", "output suppressed to avoid storing secrets")

        cancel_state = {"cancelled": False}

        def should_cancel() -> bool:
            session.expire(job, ["cancel_requested"])
            if job.cancel_requested:
                cancel_state["cancelled"] = True
            return bool(job.cancel_requested)

        extra = {}
        if spec.stdin is not None:
            extra["stdin"] = spec.stdin(job)

        try:
            result = runner.run(
                spec.argv(job),
                timeout=job.timeout_seconds,
                on_line=(
                    (lambda stream, message: None)
                    if spec.redact_logs
                    else (
                        lambda stream, message: _log_via_factory(
                            session_factory, job.id, stream, message
                        )
                    )
                ),
                should_cancel=should_cancel,
                **extra,
            )
        except (TimeoutError, CommandTimeout):
            job.status = ScanStatus.failed
            job.error = "timed out"
        except Exception as exc:  # tool failure never crashes the worker
            job.status = ScanStatus.failed
            job.error = str(exc)
        else:
            job.status = (
                ScanStatus.completed if result.returncode == 0 else ScanStatus.failed
            )
            job.error = None if result.returncode == 0 else f"exit {result.returncode}"
            if job.status == ScanStatus.completed and spec.parse is not None:
                try:
                    spec.parse(session, job, result.stdout)
                except Exception as exc:
                    job.status = ScanStatus.failed
                    job.error = f"parse error: {exc}"

        if cancel_state["cancelled"] and job.status != ScanStatus.failed:
            job.status = ScanStatus.cancelled
        job.finished_at = _now()
        session.commit()
        session.refresh(job)
        return job
