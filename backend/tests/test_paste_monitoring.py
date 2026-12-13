"""Paste monitoring tests (no real HTTP calls)."""

from __future__ import annotations

from app.paste.monitor import _extract_snippet, scan, PasteHit


def test_extract_snippet_centers_on_term():
    text = "A" * 100 + "secret@example.com" + "B" * 200
    snippet = _extract_snippet(text, "secret@example.com")
    assert "secret@example.com" in snippet
    assert len(snippet) <= 200


def test_extract_snippet_start_of_text():
    text = "secret@example.com some more text here and there"
    snippet = _extract_snippet(text, "secret@example.com")
    assert "secret@example.com" in snippet


def test_extract_snippet_missing_term():
    text = "nothing relevant here"
    snippet = _extract_snippet(text, "notfound")
    assert len(snippet) <= 200


def test_scan_no_sources_no_hits(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("PASTE_MONITOR_URLS", raising=False)
    hits = scan(["example.com"])
    assert hits == []


def test_scan_github_mocked(monkeypatch):
    from unittest.mock import MagicMock, patch
    monkeypatch.setenv("GITHUB_TOKEN", "fake_token")
    monkeypatch.delenv("PASTE_MONITOR_URLS", raising=False)
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "items": [
            {"html_url": "https://gist.github.com/user/abc", "name": "leaked.txt"}
        ]
    }
    with patch("httpx.get", return_value=mock_resp):
        hits = scan(["example.com"])
    assert len(hits) == 1
    assert hits[0].source == "github"
    assert hits[0].term == "example.com"


def test_scan_custom_url_match(monkeypatch):
    from unittest.mock import MagicMock, patch
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("PASTE_MONITOR_URLS", "https://paste.example.com/recent")
    mock_resp = MagicMock()
    mock_resp.text = "some content with victim@example.com in it"
    with patch("httpx.get", return_value=mock_resp):
        hits = scan(["victim@example.com"])
    assert len(hits) == 1
    assert hits[0].source == "custom"
    assert "victim@example.com" in hits[0].snippet


def test_scan_custom_url_no_match(monkeypatch):
    from unittest.mock import MagicMock, patch
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("PASTE_MONITOR_URLS", "https://paste.example.com/recent")
    mock_resp = MagicMock()
    mock_resp.text = "completely unrelated content"
    with patch("httpx.get", return_value=mock_resp):
        hits = scan(["secret@corp.com"])
    assert hits == []
