"""SOAR playbook engine.

A playbook is a list of conditions + a list of actions.  When an alert is
ingested, all enabled playbooks are evaluated.  The first playbook whose
conditions ALL match triggers its actions in order.

Conditions (all must match — AND logic):
  {"field": "severity",    "op": "eq",       "value": "critical"}
  {"field": "source",      "op": "eq",       "value": "suricata"}
  {"field": "source_ip",   "op": "in_cidr",  "value": "10.0.0.0/8"}
  {"field": "title",       "op": "contains", "value": "brute force"}
  {"field": "mitre",       "op": "contains", "value": "T1110"}

Supported ops: eq, neq, contains, startswith, in_cidr, gt, lt

Actions (run in order, stop on first failure unless continue_on_error):
  {"kind": "routeros_block",  "params": {"ip_field": "source_ip", "list": "blocklist"}}
  {"kind": "ad_disable",      "params": {"user_field": "raw.username"}}
  {"kind": "notify_webhook",  "params": {"url_env": "SLACK_WEBHOOK_URL", "template": "default"}}
  {"kind": "create_finding",  "params": {"severity": "high", "title_template": "..."}}
  {"kind": "suppress_alert",  "params": {}}

Each playbook run is recorded in PlaybookRun with status + action log.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import Alert, Playbook, PlaybookRun


# ---------------------------------------------------------------------------
# Condition evaluation
# ---------------------------------------------------------------------------

def _get_field(alert: Alert, field: str) -> Any:
    """Dot-notation field access: 'raw.username' → alert.raw['username']."""
    if "." in field:
        top, sub = field.split(".", 1)
        raw = getattr(alert, top, None)
        if isinstance(raw, dict):
            return raw.get(sub)
        return None
    if field == "mitre":
        raw = getattr(alert, "raw", None) or {}
        techniques = raw.get("mitre_techniques") or []
        return techniques
    return getattr(alert, field, None)


def _match_condition(alert: Alert, cond: dict) -> bool:
    field = cond["field"]
    op = cond["op"]
    expected = cond["value"]
    actual = _get_field(alert, field)

    if actual is None:
        return False

    if op == "eq":
        return str(actual).lower() == str(expected).lower()
    if op == "neq":
        return str(actual).lower() != str(expected).lower()
    if op == "contains":
        if isinstance(actual, list):
            return any(expected.lower() in str(v).lower() for v in actual)
        return expected.lower() in str(actual).lower()
    if op == "startswith":
        return str(actual).lower().startswith(str(expected).lower())
    if op == "in_cidr":
        try:
            net = ipaddress.ip_network(expected, strict=False)
            return ipaddress.ip_address(str(actual)) in net
        except ValueError:
            return False
    if op == "gt":
        try:
            return float(actual) > float(expected)
        except (TypeError, ValueError):
            return False
    if op == "lt":
        try:
            return float(actual) < float(expected)
        except (TypeError, ValueError):
            return False
    return False


def matches_conditions(alert: Alert, conditions: list[dict]) -> bool:
    return all(_match_condition(alert, c) for c in conditions)


# ---------------------------------------------------------------------------
# Action execution
# ---------------------------------------------------------------------------

def _execute_action(session: Session, alert: Alert, action: dict) -> dict:
    """Execute a single action dict. Returns {"ok": bool, "detail": str}."""
    kind = action["kind"]
    params = action.get("params", {})

    if kind == "routeros_block":
        from app.scope import policy_from_session
        from app.response.routeros_block import RouterOSBlockClient
        ip_field = params.get("ip_field", "source_ip")
        ip = _get_field(alert, ip_field)
        if not ip:
            return {"ok": False, "detail": f"field {ip_field} is empty"}
        list_name = params.get("list", "blocklist")
        try:
            scope = policy_from_session(session)
            client = RouterOSBlockClient.from_env()
            client.block(ip, list_name, comment=f"playbook alert {alert.id}", scope=scope)
            return {"ok": True, "detail": f"blocked {ip} in {list_name}"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    if kind == "ad_disable":
        from app.scope import policy_from_session
        from app.response.ad_disable import ADClient
        user_field = params.get("user_field", "raw.username")
        username = _get_field(alert, user_field)
        if not username:
            return {"ok": False, "detail": f"field {user_field} is empty"}
        try:
            scope = policy_from_session(session)
            client = ADClient.from_env()
            client.disable(username, scope=scope)
            return {"ok": True, "detail": f"AD disabled {username}"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    if kind == "notify_webhook":
        import urllib.request
        url_env = params.get("url_env", "SLACK_WEBHOOK_URL")
        url = os.environ.get(url_env)
        if not url:
            return {"ok": False, "detail": f"env {url_env} not set"}
        body = json.dumps({
            "text": (
                f"*SOAR alert*: {alert.title or 'untitled'}\n"
                f"Severity: {alert.severity.value if alert.severity else 'unknown'}\n"
                f"Source: {alert.source} | IP: {alert.source_ip}"
            )
        }).encode()
        try:
            req = urllib.request.Request(
                url, data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10):
                pass
            return {"ok": True, "detail": f"webhook sent to {url_env}"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    if kind == "suppress_alert":
        alert.suppressed = True
        return {"ok": True, "detail": "alert suppressed"}

    if kind == "create_finding":
        from app.models import Finding, Severity as Sev
        title = params.get("title_template", "SOAR: {title}").format(
            title=alert.title or "", source=alert.source or ""
        )
        sev_str = params.get("severity", "medium")
        try:
            sev = Sev[sev_str]
        except KeyError:
            sev = Sev.medium
        finding = Finding(
            title=title,
            severity=sev,
            status="open",
            source="soar",
            created_at=datetime.now(timezone.utc),
        )
        session.add(finding)
        return {"ok": True, "detail": f"finding created: {title}"}

    return {"ok": False, "detail": f"unknown action kind: {kind}"}


# ---------------------------------------------------------------------------
# Playbook runner
# ---------------------------------------------------------------------------

def run_playbook(session: Session, playbook: Playbook, alert: Alert) -> PlaybookRun:
    conditions = playbook.conditions or []
    actions = playbook.actions or []
    action_log: list[dict] = []
    status = "success"

    for action in actions:
        result = _execute_action(session, alert, action)
        action_log.append({"action": action["kind"], **result})
        if not result["ok"] and not action.get("continue_on_error"):
            status = "partial"
            break

    run = PlaybookRun(
        playbook_id=playbook.id,
        alert_id=alert.id,
        status=status,
        action_log=action_log,
        triggered_at=datetime.now(timezone.utc),
    )
    session.add(run)
    playbook.run_count = (playbook.run_count or 0) + 1
    playbook.last_triggered_at = datetime.now(timezone.utc)
    return run


def evaluate_playbooks(session: Session, alert: Alert) -> list[PlaybookRun]:
    """Evaluate all enabled playbooks against an alert. Return triggered runs."""
    from sqlalchemy import select
    playbooks = session.execute(
        select(Playbook).where(Playbook.enabled == True).order_by(Playbook.priority)  # noqa: E712
    ).scalars().all()
    runs = []
    for pb in playbooks:
        if matches_conditions(alert, pb.conditions or []):
            run = run_playbook(session, pb, alert)
            runs.append(run)
            if pb.stop_on_match:
                break
    return runs
