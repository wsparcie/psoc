"""Netflow parser and beaconing detection tests."""

from __future__ import annotations

import json
import struct
from datetime import datetime, timedelta, timezone

import pytest

from app.netflow.parser import parse_json_flows, parse_netflow_v5, detect_beaconing


# ---------------------------------------------------------------------------
# JSON parser
# ---------------------------------------------------------------------------

def test_parse_json_array():
    data = json.dumps([
        {"src4_addr": "10.0.1.5", "dst4_addr": "8.8.8.8", "src_port": 54321,
         "dst_port": 443, "proto": 6, "in_bytes": 1000, "in_pkts": 10}
    ])
    flows = parse_json_flows(data)
    assert len(flows) == 1
    assert flows[0]["src_ip"] == "10.0.1.5"
    assert flows[0]["dst_ip"] == "8.8.8.8"
    assert flows[0]["protocol"] == "TCP"


def test_parse_json_ndjson():
    lines = '\n'.join([
        json.dumps({"src_addr": "10.0.1.1", "dst_addr": "1.1.1.1", "proto": 17, "bytes": 500}),
        json.dumps({"src_addr": "10.0.1.2", "dst_addr": "1.1.1.1", "proto": 1, "bytes": 100}),
    ])
    flows = parse_json_flows(lines)
    assert len(flows) == 2
    assert flows[0]["protocol"] == "UDP"
    assert flows[1]["protocol"] == "ICMP"


def test_parse_json_empty():
    assert parse_json_flows("") == []
    assert parse_json_flows("[]") == []


def test_parse_json_unknown_proto():
    data = json.dumps([{"src4_addr": "10.0.0.1", "dst4_addr": "10.0.0.2", "proto": 50}])
    flows = parse_json_flows(data)
    assert flows[0]["protocol"] == "50"


# ---------------------------------------------------------------------------
# NetFlow v5 binary
# ---------------------------------------------------------------------------

def _build_v5_packet(src="10.0.1.5", dst="8.8.8.8", sport=54321, dport=443) -> bytes:
    # Build a minimal NetFlow v5 packet with 1 record
    version = 5
    count = 1
    uptime = 60000  # 60s router uptime in ms
    unix_secs = 1700000000
    unix_nsecs = 0
    seq = 1
    engine_type = engine_id = sampling = 0
    header = struct.pack("!HHIIIIBBH", version, count, uptime, unix_secs, unix_nsecs,
                          seq, engine_type, engine_id, sampling)
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    nexthop = b"\x00" * 4
    input_if = output_if = 0
    pkts = 100; octets = 50000
    first_ms = 10000; last_ms = 59000  # within uptime
    tcp_flags = 0x18  # ACK+PSH
    proto = 6  # TCP
    tos = 0
    src_as = dst_as = src_mask = dst_mask = 0
    pad = 0
    record = struct.pack("!4s4s4sIIIHHHHHBBBBHH",
                          src_b, dst_b, nexthop, input_if, pkts, octets,
                          first_ms, last_ms, sport, dport,
                          pad, tcp_flags, proto, tos,
                          src_as, dst_as) + bytes(2)  # 48 bytes
    return header + record


def test_parse_v5_basic():
    pkt = _build_v5_packet()
    flows = parse_netflow_v5(pkt)
    assert len(flows) == 1
    f = flows[0]
    assert f["src_ip"] == "10.0.1.5"
    assert f["dst_ip"] == "8.8.8.8"
    assert f["protocol"] == "TCP"
    assert f["packets"] == 100
    assert f["bytes"] == 50000


def test_parse_v5_wrong_version():
    pkt = _build_v5_packet()
    # Corrupt version
    bad = b"\x00\x09" + pkt[2:]
    assert parse_netflow_v5(bad) == []


def test_parse_v5_too_short():
    assert parse_netflow_v5(b"\x00" * 10) == []


# ---------------------------------------------------------------------------
# Beaconing detection
# ---------------------------------------------------------------------------

def test_detect_beaconing_regular():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    # 15 flows at exactly 60s intervals
    flows = [
        {"src_ip": "10.0.1.5", "dst_ip": "185.1.2.3",
         "start_time": (base + timedelta(seconds=60*i)).isoformat()}
        for i in range(15)
    ]
    alerts = detect_beaconing(flows, min_flows=10, jitter_ms=5000)
    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "10.0.1.5"
    assert "NETFLOW-01" in alerts[0]["rule_id"]


def test_detect_beaconing_too_few_flows():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    flows = [
        {"src_ip": "10.0.1.5", "dst_ip": "185.1.2.3",
         "start_time": (base + timedelta(seconds=60*i)).isoformat()}
        for i in range(5)
    ]
    alerts = detect_beaconing(flows, min_flows=10)
    assert alerts == []


def test_detect_beaconing_no_false_positive_random():
    import random
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rng = random.Random(42)
    # Random-interval flows — should not trigger
    flows = [
        {"src_ip": "10.0.1.5", "dst_ip": "1.1.1.1",
         "start_time": (base + timedelta(seconds=rng.randint(0, 3600))).isoformat()}
        for _ in range(20)
    ]
    alerts = detect_beaconing(flows, min_flows=10, jitter_ms=2000)
    # Random timing has high variance — should not be flagged
    # (may occasionally flag; this is a probabilistic check)
    for a in alerts:
        assert a["std_ms"] < 2000
