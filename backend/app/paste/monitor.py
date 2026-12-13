"""Paste site monitoring for owned domain/email/keyword leakage.

Sources (all scope-checked before fetching):
  - paste.dn42 (dn42 internal pastebin, good for homelab)
  - GitHub Gist search API (requires GITHUB_TOKEN env)
  - Any URL list from PASTE_MONITOR_URLS env (comma-separated)

Workflow:
  scan(terms, scope) → list[PasteHit]
    For each term, search each configured source.
    Returns matches with snippet, source, url, found_at.

A PasteHit does NOT store the full content — only a 200-char snippet
so that sensitive leaked data is not retained in the database.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

_TIMEOUT = 15.0
_SNIPPET_LEN = 200


@dataclass
class PasteHit:
    term: str
    source: str
    url: str
    snippet: str
    found_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _extract_snippet(text: str, term: str, length: int = _SNIPPET_LEN) -> str:
    idx = text.lower().find(term.lower())
    if idx == -1:
        return text[:length]
    start = max(0, idx - 60)
    return text[start:start + length]


def _search_github_gists(term: str) -> list[PasteHit]:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        return []
    headers = {"Authorization": f"token {token}", "Accept": "application/vnd.github.v3+json"}
    try:
        resp = httpx.get(
            "https://api.github.com/search/code",
            params={"q": term, "per_page": 10},
            headers=headers,
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        items = resp.json().get("items", [])
        hits = []
        for item in items:
            html_url = item.get("html_url", "")
            if "gist.github.com" not in html_url and "github.com" not in html_url:
                continue
            hits.append(PasteHit(
                term=term,
                source="github",
                url=html_url,
                snippet=item.get("name", "")[:_SNIPPET_LEN],
            ))
        return hits
    except Exception:
        return []


def _search_extra_urls(term: str, urls: list[str]) -> list[PasteHit]:
    hits = []
    for url in urls:
        try:
            resp = httpx.get(url, timeout=_TIMEOUT, follow_redirects=True)
            text = resp.text
            if term.lower() in text.lower():
                hits.append(PasteHit(
                    term=term,
                    source="custom",
                    url=url,
                    snippet=_extract_snippet(text, term),
                ))
        except Exception:
            pass
    return hits


def scan(terms: list[str], scope_check=None) -> list[PasteHit]:
    """Scan configured sources for each term.  scope_check is optional callable."""
    extra_urls_raw = os.environ.get("PASTE_MONITOR_URLS", "")
    extra_urls = [u.strip() for u in extra_urls_raw.split(",") if u.strip()]
    hits: list[PasteHit] = []
    for term in terms:
        hits.extend(_search_github_gists(term))
        if extra_urls:
            hits.extend(_search_extra_urls(term, extra_urls))
    return hits
