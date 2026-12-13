"""RouterOS client tests (mocked HTTP)."""

from __future__ import annotations

import os
from unittest.mock import patch, MagicMock

import pytest

from app.routeros.client import get_resource, get_interfaces


def _mock_client(resource_data, iface_data=None):
    responses = {
        "/system/resource": resource_data,
        "/interface": iface_data or [],
    }

    def _get(path, **kwargs):
        r = MagicMock()
        r.status_code = 200
        r.json.return_value = responses.get(path, {})
        r.raise_for_status = MagicMock()
        return r

    inst = MagicMock()
    inst.__enter__ = lambda s: inst
    inst.__exit__ = MagicMock(return_value=False)
    inst.get.side_effect = _get
    return inst


_RESOURCE = {
    "uptime": "1d2h3m",
    "cpu-load": "12",
    "free-memory": "128000000",
    "total-memory": "256000000",
    "version": "7.12",
    "board-name": "CCR2004",
}

_IFACES = [
    {"name": "ether1", "type": "ether", "running": True, "disabled": False,
     "rx-byte": "1000000", "tx-byte": "2000000",
     "rx-packet": "5000", "tx-packet": "4000",
     "rx-error": "0", "tx-error": "0", "mac-address": "aa:bb:cc:dd:ee:ff"},
    {"name": "ether2", "type": "ether", "running": False, "disabled": False,
     "rx-byte": "0", "tx-byte": "0",
     "rx-packet": "0", "tx-packet": "0",
     "rx-error": "10", "tx-error": "5", "mac-address": "aa:bb:cc:dd:ee:00"},
]


def test_get_resource_parses():
    with patch.dict(os.environ, {"ROUTEROS_HOST": "192.168.88.1",
                                  "ROUTEROS_PASSWORD": "secret"}), \
         patch("httpx.Client", return_value=_mock_client(_RESOURCE)):
        r = get_resource()
    assert r.cpu_load == 12
    assert r.board_name == "CCR2004"
    assert r.total_memory == 256000000


def test_get_interfaces_parses():
    with patch.dict(os.environ, {"ROUTEROS_HOST": "192.168.88.1",
                                  "ROUTEROS_PASSWORD": "secret"}), \
         patch("httpx.Client", return_value=_mock_client(_RESOURCE, _IFACES)):
        ifaces = get_interfaces()
    assert len(ifaces) == 2
    ether1 = next(i for i in ifaces if i.name == "ether1")
    assert ether1.running is True
    assert ether1.rx_byte == 1000000


def test_get_interfaces_errors_detected():
    with patch.dict(os.environ, {"ROUTEROS_HOST": "192.168.88.1",
                                  "ROUTEROS_PASSWORD": "secret"}), \
         patch("httpx.Client", return_value=_mock_client(_RESOURCE, _IFACES)):
        ifaces = get_interfaces()
    ether2 = next(i for i in ifaces if i.name == "ether2")
    assert ether2.rx_error == 10
    assert ether2.tx_error == 5


def test_no_host_raises():
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(RuntimeError, match="ROUTEROS_HOST"):
            get_resource()
