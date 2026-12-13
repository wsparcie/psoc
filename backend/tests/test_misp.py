"""MISP client tests (mocked HTTP)."""

from __future__ import annotations

import pytest
from unittest.mock import MagicMock, patch

from app.misp.client import MISPClient


FAKE_EVENTS = [{"Event": {"uuid": "aaa", "info": "test"}}]
FAKE_ATTRS = {
    "response": {
        "Attribute": [
            {"uuid": "bbb", "type": "ip-src", "value": "185.1.2.3",
             "category": "Network activity", "comment": "", "event_id": "1"},
        ]
    }
}


def _client() -> MISPClient:
    return MISPClient("https://misp.test", "FAKE_KEY")


def test_pull_events():
    mock_resp = MagicMock()
    mock_resp.json.return_value = FAKE_EVENTS
    with patch("httpx.get", return_value=mock_resp):
        result = _client().pull_events()
    assert len(result) == 1
    assert result[0]["Event"]["uuid"] == "aaa"


def test_pull_attributes():
    mock_resp = MagicMock()
    mock_resp.json.return_value = FAKE_ATTRS
    with patch("httpx.post", return_value=mock_resp):
        result = _client().pull_attributes(["ip-src"])
    assert len(result) == 1
    assert result[0]["value"] == "185.1.2.3"


def test_push_event():
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"Event": {"uuid": "new-uuid"}}
    with patch("httpx.post", return_value=mock_resp):
        uuid = _client().push_event({"Event": {"info": "test"}})
    assert uuid == "new-uuid"


def test_push_attribute():
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"Attribute": {"uuid": "attr-uuid"}}
    with patch("httpx.post", return_value=mock_resp):
        uuid = _client().push_attribute("event-id", {"type": "ip-src", "value": "1.2.3.4"})
    assert uuid == "attr-uuid"


def test_from_env_missing_raises(monkeypatch):
    monkeypatch.delenv("MISP_URL", raising=False)
    monkeypatch.delenv("MISP_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        MISPClient.from_env()
