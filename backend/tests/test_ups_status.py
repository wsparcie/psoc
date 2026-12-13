"""UPS (NUT) status client tests (mocked socket)."""

from __future__ import annotations

import os
from unittest.mock import patch, MagicMock

import pytest

from app.ups.client import get_ups_status, _upsd_query


_NUT_RESPONSE = b"""BEGIN LIST VAR ups
VAR ups ups.status "OL"
VAR ups battery.charge "95"
VAR ups battery.runtime "3600"
VAR ups ups.load "12"
VAR ups input.voltage "230.0"
VAR ups output.voltage "230.0"
END LIST VAR ups
"""


def _mock_socket(data: bytes):
    mock_sock = MagicMock()
    mock_sock.__enter__ = lambda s: mock_sock
    mock_sock.__exit__ = MagicMock(return_value=False)
    mock_sock.recv.side_effect = [data, b""]
    mock_sock.sendall = MagicMock()
    mock_sock.makefile.return_value = MagicMock()
    return mock_sock


def test_get_ups_online():
    with patch.dict(os.environ, {"NUT_HOST": "127.0.0.1", "NUT_UPS": "ups"}), \
         patch("socket.create_connection", return_value=_mock_socket(_NUT_RESPONSE)):
        u = get_ups_status()
    assert u.status == "OL"
    assert u.battery_charge == 95.0
    assert u.on_battery is False
    assert u.low_battery is False


def test_get_ups_on_battery():
    data = _NUT_RESPONSE.replace(b'"OL"', b'"OB"')
    with patch.dict(os.environ, {"NUT_HOST": "127.0.0.1", "NUT_UPS": "ups"}), \
         patch("socket.create_connection", return_value=_mock_socket(data)):
        u = get_ups_status()
    assert u.on_battery is True


def test_get_ups_low_battery():
    data = _NUT_RESPONSE.replace(b'"OL"', b'"OB LB"')
    with patch.dict(os.environ, {"NUT_HOST": "127.0.0.1", "NUT_UPS": "ups"}), \
         patch("socket.create_connection", return_value=_mock_socket(data)):
        u = get_ups_status()
    assert u.low_battery is True


def test_get_ups_charge_parsed():
    with patch.dict(os.environ, {"NUT_HOST": "127.0.0.1", "NUT_UPS": "ups"}), \
         patch("socket.create_connection", return_value=_mock_socket(_NUT_RESPONSE)):
        u = get_ups_status()
    assert u.battery_runtime == 3600
    assert u.load == 12.0


def test_get_ups_connection_error():
    with patch.dict(os.environ, {"NUT_HOST": "127.0.0.1"}), \
         patch("socket.create_connection", side_effect=OSError("refused")):
        with pytest.raises(OSError):
            get_ups_status()
