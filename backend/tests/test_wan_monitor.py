"""WAN monitor tests (all mocked — no real network)."""

from __future__ import annotations

import os
from unittest.mock import patch, MagicMock

from app.wan.checker import check_wan, _ping_host, _check_http


def test_ping_host_up():
    mock = MagicMock()
    mock.returncode = 0
    with patch("subprocess.run", return_value=mock):
        r = _ping_host("1.1.1.1")
    assert r["up"] is True
    assert r["latency_ms"] is not None


def test_ping_host_down():
    mock = MagicMock()
    mock.returncode = 1
    with patch("subprocess.run", return_value=mock):
        r = _ping_host("1.1.1.1")
    assert r["up"] is False


def test_check_http_up():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    with patch("httpx.get", return_value=mock_resp):
        up, latency = _check_http("https://example.com")
    assert up is True
    assert latency is not None


def test_check_http_down():
    with patch("httpx.get", side_effect=Exception("refused")):
        up, latency = _check_http("https://example.com")
    assert up is False


def test_check_wan_all_up():
    ping_mock = MagicMock()
    ping_mock.returncode = 0
    http_mock = MagicMock()
    http_mock.status_code = 200
    with patch.dict(os.environ, {"WAN_PING_TARGETS": "1.1.1.1", "WAN_SPEEDTEST": "false"}), \
         patch("subprocess.run", return_value=ping_mock), \
         patch("httpx.get", return_value=http_mock):
        result = check_wan()
    assert result.http_up is True
    assert all(p["up"] for p in result.ping_targets)


def test_check_wan_speedtest_skipped_when_not_enabled():
    ping_mock = MagicMock()
    ping_mock.returncode = 0
    http_mock = MagicMock()
    http_mock.status_code = 200
    with patch.dict(os.environ, {"WAN_SPEEDTEST": "false"}), \
         patch("subprocess.run", return_value=ping_mock), \
         patch("httpx.get", return_value=http_mock):
        result = check_wan()
    assert result.download_mbps is None
    assert result.speedtest_error is None
