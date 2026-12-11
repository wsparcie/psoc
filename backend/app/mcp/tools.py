"""Tool and resource definitions for the soc-center MCP server.

Handlers take an open SQLAlchemy session and the (already validated) argument
dict, and return text. Anything that talks to the network or changes state is
either absent or explicitly gated by ``SOC_MCP_ALLOW_ACTIONS``.
"""

import json

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.cve.api import _cve_dict
from app.findings_api import _finding_dict
from app.jobs.api import _job_dict, _log_dict
from app.jobs.pipeline_api import _schedule_dict
from app.models import (
    Alert,
    Cve,
    DetectionTest,
    Finding,
    FindingStatus,
    Job,
    Schedule,
    Scope,
    Severity,
)
from app.reports.markdown import build_markdown
from app.soc.api import _alert_dict, _detection_dict
from app.soc.risk import risk_scores


class ToolError(ValueError):
    """A tool failed for a reason worth showing to the caller."""


def _json(value: object) -> str:
    return json.dumps(value, indent=2, default=str)


def _enum(enum_type, value, field: str):
    try:
        return enum_type(value)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_type)
        raise ToolError(f"invalid {field}: {value!r} (allowed: {allowed})") from exc


def _limit(args: dict, default: int = 50, maximum: int = 500) -> int:
    try:
        value = int(args.get("limit", default))
    except (TypeError, ValueError) as exc:
        raise ToolError("limit must be an integer") from exc
    return max(1, min(value, maximum))


# --------------------------------------------------------------------------- #
# tool handlers
# --------------------------------------------------------------------------- #


def list_findings(session: Session, args: dict) -> str:
    statement = select(Finding)
    if args.get("severity"):
        statement = statement.where(
            Finding.severity == _enum(Severity, args["severity"], "severity")
        )
    if args.get("status"):
        statement = statement.where(
            Finding.status == _enum(FindingStatus, args["status"], "status")
        )
    if args.get("cve"):
        statement = statement.where(Finding.cve == str(args["cve"]).upper())
    if args.get("kev") is not None:
        statement = statement.where(Finding.kev == bool(args["kev"]))
    if args.get("q"):
        like = f"%{args['q']}%"
        statement = statement.where(
            or_(Finding.title.ilike(like), Finding.location.ilike(like))
        )
    statement = statement.order_by(Finding.id.desc()).limit(_limit(args))
    rows = session.execute(statement).scalars().all()
    return _json([_finding_dict(finding) for finding in rows])


def get_finding(session: Session, args: dict) -> str:
    finding = session.get(Finding, _int(args, "id"))
    if finding is None:
        raise ToolError("finding not found")
    return _json(_finding_dict(finding, include_history=True))


def finding_stats(session: Session, _args: dict) -> str:
    by_severity = dict(
        session.execute(
            select(Finding.severity, func.count()).group_by(Finding.severity)
        ).all()
    )
    by_status = dict(
        session.execute(
            select(Finding.status, func.count()).group_by(Finding.status)
        ).all()
    )
    total = session.execute(select(func.count()).select_from(Finding)).scalar_one()
    return _json(
        {
            "total": total,
            "by_severity": {s.value: by_severity.get(s, 0) for s in Severity},
            "by_status": {s.value: by_status.get(s, 0) for s in FindingStatus},
        }
    )


def list_cves(session: Session, args: dict) -> str:
    statement = select(Cve)
    if args.get("kev") is not None:
        statement = statement.where(Cve.kev == bool(args["kev"]))
    if args.get("severity"):
        statement = statement.where(
            Cve.severity == _enum(Severity, args["severity"], "severity")
        )
    if args.get("q"):
        like = f"%{args['q']}%"
        statement = statement.where(
            or_(Cve.cve_id.ilike(like), Cve.description.ilike(like))
        )
    statement = statement.order_by(Cve.cve_id).limit(_limit(args))
    rows = session.execute(statement).scalars().all()
    return _json([_cve_dict(row) for row in rows])


def get_cve(session: Session, args: dict) -> str:
    cve_id = str(args.get("cve_id") or "").upper()
    if not cve_id:
        raise ToolError("cve_id is required")
    row = session.execute(
        select(Cve).where(Cve.cve_id == cve_id)
    ).scalar_one_or_none()
    if row is None:
        raise ToolError("CVE not found")
    return _json(_cve_dict(row))


def list_alerts(session: Session, args: dict) -> str:
    statement = select(Alert)
    if args.get("source"):
        statement = statement.where(Alert.source == args["source"])
    if args.get("severity"):
        statement = statement.where(
            Alert.severity == _enum(Severity, args["severity"], "severity")
        )
    if args.get("host"):
        statement = statement.where(Alert.host == args["host"])
    statement = statement.order_by(Alert.id.desc()).limit(_limit(args))
    rows = session.execute(statement).scalars().all()
    return _json([_alert_dict(alert) for alert in rows])


def risk_by_host(session: Session, _args: dict) -> str:
    return _json(risk_scores(session))


def list_jobs(session: Session, args: dict) -> str:
    statement = select(Job).order_by(Job.id.desc())
    if args.get("status"):
        statement = statement.where(Job.status == args["status"])
    statement = statement.limit(_limit(args))
    rows = session.execute(statement).scalars().all()
    return _json([_job_dict(job) for job in rows])


def get_job(session: Session, args: dict) -> str:
    job = session.get(Job, _int(args, "id"))
    if job is None:
        raise ToolError("job not found")
    return _json(_job_dict(job))


def get_job_logs(session: Session, args: dict) -> str:
    job_id = _int(args, "id")
    if session.get(Job, job_id) is None:
        raise ToolError("job not found")
    from app.models import JobLog

    entries = (
        session.execute(
            select(JobLog).where(JobLog.job_id == job_id).order_by(JobLog.id)
        )
        .scalars()
        .all()
    )
    return _json([_log_dict(entry) for entry in entries])


def list_scope(session: Session, _args: dict) -> str:
    rows = session.execute(select(Scope).order_by(Scope.id)).scalars().all()
    return _json(
        [
            {
                "id": entry.id,
                "kind": entry.kind.value,
                "value": entry.value,
                "created_at": entry.created_at.isoformat()
                if entry.created_at
                else None,
            }
            for entry in rows
        ]
    )


def check_scope(session: Session, args: dict) -> str:
    from app.scope import OutOfScope
    from app.scope_store import policy_from_session

    target = str(args.get("target") or "").strip()
    if not target:
        raise ToolError("target is required")
    try:
        host = policy_from_session(session).check(target)
    except OutOfScope as exc:
        raise ToolError("target not allowed") from exc
    return _json({"target": target, "host": host, "allowed": True})


def list_detections(session: Session, _args: dict) -> str:
    rows = session.execute(
        select(DetectionTest).order_by(DetectionTest.id)
    ).scalars().all()
    return _json([_detection_dict(test) for test in rows])


def list_schedules(session: Session, _args: dict) -> str:
    rows = session.execute(select(Schedule).order_by(Schedule.id)).scalars().all()
    return _json([_schedule_dict(schedule) for schedule in rows])


def findings_report_markdown(session: Session, _args: dict) -> str:
    return build_markdown(session)


def queue_scan(session: Session, args: dict) -> str:
    from app.jobs.service import UnknownTool, enqueue
    from app.jobs.tools import ToolPreconditionError, default_tools
    from app.scope import OutOfScope

    tool = str(args.get("tool") or "").strip()
    target = str(args.get("target") or "").strip()
    if not tool or not target:
        raise ToolError("tool and target are required")
    params = args.get("params") or {}
    if not isinstance(params, dict):
        raise ToolError("params must be an object")
    timeout = args.get("timeout_seconds", 300)
    try:
        timeout = int(timeout)
    except (TypeError, ValueError) as exc:
        raise ToolError("timeout_seconds must be an integer") from exc
    try:
        job = enqueue(
            session,
            tool=tool,
            target=target,
            params=params,
            timeout_seconds=timeout,
            actor="mcp",
            ip=None,
            tools=default_tools(),
        )
    except OutOfScope as exc:
        raise ToolError("target not allowed") from exc
    except UnknownTool as exc:
        raise ToolError(f"unknown tool: {exc}") from exc
    except ToolPreconditionError as exc:
        raise ToolError(str(exc)) from exc
    return _json(_job_dict(job))


def _int(args: dict, key: str) -> int:
    value = args.get(key)
    if value is None:
        raise ToolError(f"{key} is required")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"{key} must be an integer") from exc


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #

_SCOPE_PROP = {"type": "string", "description": "Target host, URL or CIDR."}


def build_tools(allow_actions: bool = False) -> list[dict]:
    tools = [
        {
            "name": "list_findings",
            "description": "List tracked findings, newest first. Filter by severity, status, CVE, KEV or text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": [s.value for s in Severity]},
                    "status": {
                        "type": "string",
                        "enum": [s.value for s in FindingStatus],
                    },
                    "cve": {"type": "string"},
                    "kev": {"type": "boolean"},
                    "q": {"type": "string", "description": "Match title or location."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "additionalProperties": False,
            },
            "handler": list_findings,
        },
        {
            "name": "get_finding",
            "description": "Get one finding with its full status history.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "integer"}},
                "required": ["id"],
                "additionalProperties": False,
            },
            "handler": get_finding,
        },
        {
            "name": "finding_stats",
            "description": "Counts of findings grouped by severity and status.",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "handler": finding_stats,
        },
        {
            "name": "list_cves",
            "description": "Search the local CVE library (NVD + KEV + EPSS).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": [s.value for s in Severity]},
                    "kev": {"type": "boolean"},
                    "q": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "additionalProperties": False,
            },
            "handler": list_cves,
        },
        {
            "name": "get_cve",
            "description": "Get one CVE by id, e.g. CVE-2021-44228.",
            "inputSchema": {
                "type": "object",
                "properties": {"cve_id": {"type": "string"}},
                "required": ["cve_id"],
                "additionalProperties": False,
            },
            "handler": get_cve,
        },
        {
            "name": "list_alerts",
            "description": "List normalised Wazuh/Suricata alerts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {"type": "string"},
                    "severity": {"type": "string", "enum": [s.value for s in Severity]},
                    "host": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "additionalProperties": False,
            },
            "handler": list_alerts,
        },
        {
            "name": "risk_by_host",
            "description": "Per-host risk score combining alerts and findings.",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "handler": risk_by_host,
        },
        {
            "name": "list_jobs",
            "description": "List scan jobs, newest first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "additionalProperties": False,
            },
            "handler": list_jobs,
        },
        {
            "name": "get_job",
            "description": "Get one scan job.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "integer"}},
                "required": ["id"],
                "additionalProperties": False,
            },
            "handler": get_job,
        },
        {
            "name": "get_job_logs",
            "description": "Get the recorded log lines for a scan job.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "integer"}},
                "required": ["id"],
                "additionalProperties": False,
            },
            "handler": get_job_logs,
        },
        {
            "name": "list_scope",
            "description": "List allow/deny scope entries. Default deny: empty scope blocks all scans.",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "handler": list_scope,
        },
        {
            "name": "check_scope",
            "description": "Check whether a target is allowed by the scope policy.",
            "inputSchema": {
                "type": "object",
                "properties": {"target": _SCOPE_PROP},
                "required": ["target"],
                "additionalProperties": False,
            },
            "handler": check_scope,
        },
        {
            "name": "list_detections",
            "description": "List MITRE-mapped detection tests and their last run.",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "handler": list_detections,
        },
        {
            "name": "list_schedules",
            "description": "List scheduled recon runs.",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "handler": list_schedules,
        },
        {
            "name": "findings_report_markdown",
            "description": "Return the findings report as Markdown.",
            "inputSchema": {"type": "object", "additionalProperties": False},
            "handler": findings_report_markdown,
        },
    ]
    if allow_actions:
        tools.append(
            {
                "name": "queue_scan",
                "description": (
                    "Queue a scan job for an in-scope target. The target is "
                    "scope-checked; out-of-scope targets are refused."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": {"type": "string"},
                        "target": _SCOPE_PROP,
                        "params": {"type": "object"},
                        "timeout_seconds": {"type": "integer", "minimum": 1},
                    },
                    "required": ["tool", "target"],
                    "additionalProperties": False,
                },
                "handler": queue_scan,
            }
        )
    return tools


def _resource_scope(session: Session) -> str:
    return list_scope(session, {})


def _resource_risk(session: Session) -> str:
    return _json(risk_scores(session))


def _resource_findings(session: Session) -> str:
    rows = (
        session.execute(select(Finding).order_by(Finding.id.desc()).limit(200))
        .scalars()
        .all()
    )
    return _json([_finding_dict(finding) for finding in rows])


def build_resources() -> list[dict]:
    return [
        {
            "uri": "soc://report/findings.md",
            "name": "Findings report",
            "description": "Markdown summary and every finding.",
            "mimeType": "text/markdown",
            "handler": findings_report_markdown,
        },
        {
            "uri": "soc://risk",
            "name": "Risk by host",
            "description": "Per-host risk scores from alerts and findings.",
            "mimeType": "application/json",
            "handler": _resource_risk,
        },
        {
            "uri": "soc://scope",
            "name": "Scope",
            "description": "Allow/deny scope entries.",
            "mimeType": "application/json",
            "handler": _resource_scope,
        },
        {
            "uri": "soc://findings",
            "name": "Findings (latest 200)",
            "description": "Recent findings as JSON.",
            "mimeType": "application/json",
            "handler": _resource_findings,
        },
    ]
