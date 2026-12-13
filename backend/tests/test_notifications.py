"""Notification channel dispatcher tests (no real HTTP/SMTP)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch, call

import pytest

from app.notify.channels import (
    NotificationPayload,
    send_slack,
    send_teams,
    send_pagerduty,
    dispatch,
)


def _n(severity="high") -> NotificationPayload:
    return NotificationPayload(title="Test alert", body="Something happened", severity=severity)


# ---------------------------------------------------------------------------
# Slack
# ---------------------------------------------------------------------------

def test_slack_sent():
    with patch("urllib.request.urlopen") as mock_open:
        mock_open.return_value.__enter__ = lambda s: s
        mock_open.return_value.__exit__ = MagicMock(return_value=False)
        result = send_slack(_n(), url="https://hooks.slack.com/fake")
    assert result.ok is True
    assert result.channel == "slack"


def test_slack_no_url():
    result = send_slack(_n(), url=None)
    # Only fails if env is also not set
    import os
    if not os.environ.get("SLACK_WEBHOOK_URL"):
        assert result.ok is False


def test_slack_network_error():
    with patch("urllib.request.urlopen", side_effect=Exception("timeout")):
        result = send_slack(_n(), url="https://hooks.slack.com/fake")
    assert result.ok is False
    assert "timeout" in result.detail


def test_slack_severity_emoji():
    captured = []
    def fake_open(req, timeout=None):
        captured.append(json.loads(req.data))
        ctx = MagicMock()
        ctx.__enter__ = lambda s: s
        ctx.__exit__ = MagicMock(return_value=False)
        return ctx
    with patch("urllib.request.urlopen", side_effect=fake_open):
        send_slack(NotificationPayload(title="X", body="Y", severity="critical"),
                   url="https://hooks.slack.com/fake")
    assert ":red_circle:" in captured[0]["text"]


# ---------------------------------------------------------------------------
# Teams
# ---------------------------------------------------------------------------

def test_teams_sent():
    with patch("urllib.request.urlopen") as mock_open:
        mock_open.return_value.__enter__ = lambda s: s
        mock_open.return_value.__exit__ = MagicMock(return_value=False)
        result = send_teams(_n(), url="https://teams.example.com/fake")
    assert result.ok is True


def test_teams_no_url():
    import os
    if not os.environ.get("TEAMS_WEBHOOK_URL"):
        result = send_teams(_n(), url=None)
        assert result.ok is False


# ---------------------------------------------------------------------------
# PagerDuty
# ---------------------------------------------------------------------------

def test_pagerduty_sent():
    with patch("urllib.request.urlopen") as mock_open:
        mock_open.return_value.__enter__ = lambda s: s
        mock_open.return_value.__exit__ = MagicMock(return_value=False)
        result = send_pagerduty(_n(), routing_key="FAKE_KEY")
    assert result.ok is True


def test_pagerduty_no_key():
    import os
    if not os.environ.get("PAGERDUTY_ROUTING_KEY"):
        result = send_pagerduty(_n(), routing_key=None)
        assert result.ok is False


# ---------------------------------------------------------------------------
# dispatch router
# ---------------------------------------------------------------------------

def test_dispatch_unknown_channel():
    result = dispatch("pigeon_mail", _n())
    assert result.ok is False
    assert "unknown" in result.detail


def test_dispatch_slack():
    with patch("app.notify.channels.send_slack") as mock_slack:
        mock_slack.return_value = MagicMock(ok=True, channel="slack", detail="sent")
        result = dispatch("slack", _n(), url="https://x")
    mock_slack.assert_called_once()
    assert result.ok is True
