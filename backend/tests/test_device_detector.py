"""New device detector tests (mocked ARP cache)."""

from __future__ import annotations

from unittest.mock import patch, mock_open

from app.netmap.arp import read_arp_cache, ArpEntry

_ARP_CACHE = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.50     0x1         0x2         11:22:33:44:55:66     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
"""


def test_read_arp_cache_parses_entries():
    with patch("builtins.open", mock_open(read_data=_ARP_CACHE)):
        entries = read_arp_cache()
    assert len(entries) == 2
    macs = {e.mac for e in entries}
    assert "aa:bb:cc:dd:ee:ff" in macs
    assert "11:22:33:44:55:66" in macs


def test_read_arp_cache_skips_zero_mac():
    with patch("builtins.open", mock_open(read_data=_ARP_CACHE)):
        entries = read_arp_cache()
    macs = {e.mac for e in entries}
    assert "00:00:00:00:00:00" not in macs


def test_read_arp_cache_unavailable():
    with patch("builtins.open", side_effect=OSError("no /proc")):
        entries = read_arp_cache()
    assert entries == []


def test_arp_scan_falls_back_on_missing_binary():
    with patch("subprocess.run", side_effect=FileNotFoundError()), \
         patch("app.netmap.arp.read_arp_cache", return_value=[
             ArpEntry(ip="10.0.0.1", mac="aa:bb:cc:dd:ee:ff", iface="eth0")
         ]):
        entries = __import__("app.netmap.arp", fromlist=["arp_scan"]).arp_scan("10.0.0.0/24")
    assert len(entries) == 1
