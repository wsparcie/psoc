"""Syslog parser tests."""

from __future__ import annotations

from app.syslog.receiver import parse_syslog, SEVERITIES, FACILITIES


def test_parse_rfc3164_basic():
    raw = b"<13>Jan  1 00:00:00 router kernel: link up"
    msg = parse_syslog(raw, source_ip="192.168.1.1")
    assert msg.facility == "user"   # 13 >> 3 = 1
    assert msg.severity == "notice" # 13 & 7 = 5
    assert msg.source_ip == "192.168.1.1"


def test_parse_emergency():
    raw = b"<0>firewall kernel: PANIC"
    msg = parse_syslog(raw)
    assert msg.severity_num == 0
    assert msg.severity == "emergency"


def test_parse_error_severity():
    raw = b"<11>switch: port down"  # 11 = daemon(1).error(3)
    msg = parse_syslog(raw)
    assert msg.severity_num == 3
    assert msg.severity == "error"


def test_parse_no_pri():
    raw = b"plain message without priority"
    msg = parse_syslog(raw)
    assert msg.severity == "notice"   # default pri 13 → notice
    assert msg.message != ""


def test_parse_hostname_extracted():
    raw = b"<14>myrouter some message here"
    msg = parse_syslog(raw)
    assert msg.hostname == "myrouter"
    assert "some message" in msg.message


def test_parse_truncates_raw():
    raw = b"<13>" + b"x" * 2000
    msg = parse_syslog(raw)
    assert len(msg.raw) <= 1024


def test_severity_map_complete():
    for num in range(8):
        assert num in SEVERITIES
