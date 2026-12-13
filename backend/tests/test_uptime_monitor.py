"""Uptime monitor checker tests (no real network)."""

from __future__ import annotations

import socket
import subprocess
from unittest.mock import patch, MagicMock

from app.uptime.checker import check_ping, check_http, check_tcp


def test_check_ping_up():
    mock = MagicMock()
    mock.returncode = 0
    with patch("subprocess.run", return_value=mock):
        r = check_ping("192.168.1.1")
    assert r.up is True
    assert r.latency_ms is not None


def test_check_ping_down():
    mock = MagicMock()
    mock.returncode = 1
    with patch("subprocess.run", return_value=mock):
        r = check_ping("192.168.1.1")
    assert r.up is False
    assert r.error == "no reply"


def test_check_ping_timeout():
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["ping"], 2)):
        r = check_ping("192.168.1.1")
    assert r.up is False
    assert r.error == "timeout"


def test_check_http_up():
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    with patch("httpx.get", return_value=mock_resp):
        r = check_http("proxmox.local", port=8006, https=True)
    assert r.up is True
    assert r.status_code == 200


def test_check_http_server_error():
    mock_resp = MagicMock()
    mock_resp.status_code = 503
    with patch("httpx.get", return_value=mock_resp):
        r = check_http("service.local")
    assert r.up is False


def test_check_http_connection_error():
    with patch("httpx.get", side_effect=Exception("refused")):
        r = check_http("offline.local")
    assert r.up is False
    assert r.error is not None


def test_check_tcp_up():
    with patch("socket.create_connection", return_value=MagicMock(
        __enter__=lambda s: s, __exit__=MagicMock(return_value=False)
    )):
        r = check_tcp("192.168.1.1", 22)
    assert r.up is True


def test_check_tcp_refused():
    with patch("socket.create_connection", side_effect=ConnectionRefusedError()):
        r = check_tcp("192.168.1.1", 22)
    assert r.up is False
