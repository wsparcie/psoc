"""Notification channel dispatchers.

Channels:
  slack      — incoming webhook (SLACK_WEBHOOK_URL env)
  teams      — Microsoft Teams incoming webhook (TEAMS_WEBHOOK_URL env)
  email      — SMTP via app.reports.mailer (reuses existing SmtpMailer)
  pagerduty  — PagerDuty Events v2 API (PAGERDUTY_ROUTING_KEY env)

Each dispatcher accepts a NotificationPayload and returns ok/detail.
No secrets are logged — only the channel type and outcome.
"""

from __future__ import annotations

import json
import os
import smtplib
import urllib.request
from dataclasses import dataclass
from email.mime.text import MIMEText
from typing import Any


@dataclass
class NotificationPayload:
    title: str
    body: str
    severity: str = "medium"  # critical/high/medium/low/info
    source: str = "soc-center"
    alert_id: int | None = None
    extra: dict[str, Any] | None = None


@dataclass
class DispatchResult:
    ok: bool
    channel: str
    detail: str


def _post_json(url: str, payload: dict, timeout: int = 10) -> None:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout):
        pass


# ---------------------------------------------------------------------------
# Slack
# ---------------------------------------------------------------------------

_SEVERITY_EMOJI = {
    "critical": ":red_circle:",
    "high": ":orange_circle:",
    "medium": ":yellow_circle:",
    "low": ":white_circle:",
    "info": ":information_source:",
}


def send_slack(n: NotificationPayload, url: str | None = None) -> DispatchResult:
    webhook = url or os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook:
        return DispatchResult(ok=False, channel="slack", detail="SLACK_WEBHOOK_URL not set")
    emoji = _SEVERITY_EMOJI.get(n.severity.lower(), ":bell:")
    text = f"{emoji} *{n.title}*\n{n.body}"
    if n.alert_id:
        text += f"\nAlert ID: {n.alert_id}"
    try:
        _post_json(webhook, {"text": text})
        return DispatchResult(ok=True, channel="slack", detail="sent")
    except Exception as exc:
        return DispatchResult(ok=False, channel="slack", detail=str(exc))


# ---------------------------------------------------------------------------
# Microsoft Teams
# ---------------------------------------------------------------------------

def send_teams(n: NotificationPayload, url: str | None = None) -> DispatchResult:
    webhook = url or os.environ.get("TEAMS_WEBHOOK_URL")
    if not webhook:
        return DispatchResult(ok=False, channel="teams", detail="TEAMS_WEBHOOK_URL not set")
    card = {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": n.title,
        "themeColor": {"critical": "FF0000", "high": "FF8C00"}.get(n.severity.lower(), "0076D7"),
        "title": n.title,
        "text": n.body,
        "sections": [{"facts": [{"name": "Severity", "value": n.severity},
                                  {"name": "Source", "value": n.source}]}],
    }
    try:
        _post_json(webhook, card)
        return DispatchResult(ok=True, channel="teams", detail="sent")
    except Exception as exc:
        return DispatchResult(ok=False, channel="teams", detail=str(exc))


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------

def send_email(
    n: NotificationPayload,
    recipients: list[str],
    smtp_host: str | None = None,
    smtp_port: int = 587,
    smtp_user: str | None = None,
    smtp_password: str | None = None,
    from_addr: str = "soc-center@localhost",
) -> DispatchResult:
    if not recipients:
        return DispatchResult(ok=False, channel="email", detail="no recipients")
    host = smtp_host or os.environ.get("SMTP_HOST", "127.0.0.1")
    port = int(os.environ.get("SMTP_PORT", smtp_port))
    user = smtp_user or os.environ.get("SMTP_USER")
    password = smtp_password or os.environ.get("SMTP_PASSWORD")
    sender = os.environ.get("SMTP_FROM", from_addr)
    msg = MIMEText(n.body, "plain")
    msg["Subject"] = f"[{n.severity.upper()}] {n.title}"
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    try:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.ehlo()
            if port != 25:
                smtp.starttls()
            if user and password:
                smtp.login(user, password)
            smtp.sendmail(sender, recipients, msg.as_string())
        return DispatchResult(ok=True, channel="email", detail=f"sent to {len(recipients)} recipients")
    except Exception as exc:
        return DispatchResult(ok=False, channel="email", detail=str(exc))


# ---------------------------------------------------------------------------
# PagerDuty
# ---------------------------------------------------------------------------

_PD_SEVERITY = {"critical": "critical", "high": "error", "medium": "warning", "low": "info"}
_PD_URL = "https://events.pagerduty.com/v2/enqueue"


def send_pagerduty(n: NotificationPayload, routing_key: str | None = None) -> DispatchResult:
    key = routing_key or os.environ.get("PAGERDUTY_ROUTING_KEY")
    if not key:
        return DispatchResult(ok=False, channel="pagerduty", detail="PAGERDUTY_ROUTING_KEY not set")
    payload = {
        "routing_key": key,
        "event_action": "trigger",
        "payload": {
            "summary": n.title,
            "severity": _PD_SEVERITY.get(n.severity.lower(), "warning"),
            "source": n.source,
            "custom_details": {"body": n.body, **(n.extra or {})},
        },
    }
    try:
        _post_json(_PD_URL, payload)
        return DispatchResult(ok=True, channel="pagerduty", detail="sent")
    except Exception as exc:
        return DispatchResult(ok=False, channel="pagerduty", detail=str(exc))


# ---------------------------------------------------------------------------
# Dispatch router
# ---------------------------------------------------------------------------

def dispatch(channel: str, n: NotificationPayload, **kwargs) -> DispatchResult:
    if channel == "slack":
        return send_slack(n, url=kwargs.get("url"))
    if channel == "teams":
        return send_teams(n, url=kwargs.get("url"))
    if channel == "email":
        return send_email(n, recipients=kwargs.get("recipients", []))
    if channel == "pagerduty":
        return send_pagerduty(n, routing_key=kwargs.get("routing_key"))
    return DispatchResult(ok=False, channel=channel, detail=f"unknown channel: {channel}")
