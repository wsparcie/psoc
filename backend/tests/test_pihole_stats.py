"""Pi-hole / AdGuard stats client tests (mocked HTTP)."""

from __future__ import annotations

import os
from unittest.mock import patch, MagicMock

import pytest

from app.pihole.client import _fetch_pihole, _fetch_adguard, fetch_dns_stats


def _mock_client(json_data):
    mock_resp = MagicMock()
    mock_resp.json.return_value = json_data
    mock_resp.raise_for_status = MagicMock()
    inst = MagicMock()
    inst.__enter__ = lambda s: inst
    inst.__exit__ = MagicMock(return_value=False)
    inst.get.return_value = mock_resp
    return inst


_PIHOLE_SUMMARY = {
    "dns_queries_today": "5000",
    "ads_blocked_today": "1250",
    "ads_percentage_today": "25.0",
    "unique_domains": "800",
}

_ADGUARD_STATS = {
    "num_dns_queries": 3000,
    "num_blocked_filtering": 450,
    "top_blocked_domains": [{"ads.example.com": 100}],
}


def test_fetch_pihole():
    with patch.dict(os.environ, {"PIHOLE_HOST": "192.168.1.2", "PIHOLE_API_KEY": ""}), \
         patch("httpx.Client", return_value=_mock_client(_PIHOLE_SUMMARY)):
        s = _fetch_pihole()
    assert s.total_queries == 5000
    assert s.blocked_queries == 1250
    assert s.block_percent == 25.0
    assert s.source == "pihole"


def test_fetch_adguard():
    with patch.dict(os.environ, {"ADGUARD_HOST": "192.168.1.3:3000"}), \
         patch("httpx.Client", return_value=_mock_client(_ADGUARD_STATS)):
        s = _fetch_adguard()
    assert s.total_queries == 3000
    assert s.blocked_queries == 450
    assert s.block_percent == pytest.approx(15.0)
    assert s.source == "adguard"


def test_fetch_adguard_top_blocked():
    with patch.dict(os.environ, {"ADGUARD_HOST": "192.168.1.3:3000"}), \
         patch("httpx.Client", return_value=_mock_client(_ADGUARD_STATS)):
        s = _fetch_adguard()
    assert s.top_blocked[0]["domain"] == "ads.example.com"


def test_fetch_dns_stats_prefers_pihole():
    with patch.dict(os.environ, {"PIHOLE_HOST": "192.168.1.2",
                                  "ADGUARD_HOST": "192.168.1.3:3000"}), \
         patch("app.pihole.client._fetch_pihole", return_value=MagicMock(source="pihole")):
        s = fetch_dns_stats()
    assert s.source == "pihole"


def test_fetch_dns_stats_no_config_raises():
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(RuntimeError, match="not configured"):
            fetch_dns_stats()
