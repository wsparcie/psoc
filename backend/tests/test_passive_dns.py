"""Passive DNS tests (mocked socket)."""

from __future__ import annotations

from unittest.mock import patch

from app.dns.passive import resolve_live, detect_changes


def test_resolve_live_success():
    with patch("socket.getaddrinfo", return_value=[
        (None, None, None, None, ("93.184.216.34", 0)),
        (None, None, None, None, ("2606:2800:220:1:248:1893:25c8:1946", 0)),
    ]):
        ips = resolve_live("example.com")
    assert "93.184.216.34" in ips


def test_resolve_live_gaierror():
    import socket
    with patch("socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
        ips = resolve_live("nonexistent.invalid")
    assert ips == []


def test_detect_changes_new_ip():
    with patch("app.dns.passive.resolve_live", return_value=["1.2.3.4", "5.6.7.8"]):
        result = detect_changes("example.com", ["1.2.3.4"])
    assert result["changed"] is True
    assert "5.6.7.8" in result["added"]
    assert result["removed"] == []


def test_detect_changes_removed_ip():
    with patch("app.dns.passive.resolve_live", return_value=["1.2.3.4"]):
        result = detect_changes("example.com", ["1.2.3.4", "5.6.7.8"])
    assert result["changed"] is True
    assert "5.6.7.8" in result["removed"]


def test_detect_changes_no_change():
    with patch("app.dns.passive.resolve_live", return_value=["1.2.3.4"]):
        result = detect_changes("example.com", ["1.2.3.4"])
    assert result["changed"] is False


def test_detect_changes_empty_history():
    with patch("app.dns.passive.resolve_live", return_value=["1.2.3.4"]):
        result = detect_changes("example.com", [])
    assert result["changed"] is True
    assert "1.2.3.4" in result["added"]
