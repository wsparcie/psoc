"""Threat intelligence feed checker.

Checks IPs and domains against:
  - Feodo Tracker C2 blocklist (abuse.ch) — downloaded and cached locally
  - Local custom IOC list (env IOC_FILE path, one entry per line: ip/domain/hash)

External feeds are fetched at most once per FEED_TTL_SECONDS (default 3600) and
cached in memory. No data is sent to external services; only the feed is pulled.
"""

from __future__ import annotations

import os
import time
import urllib.request
from dataclasses import dataclass, field
from typing import ClassVar

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt"
FEED_TTL_SECONDS = int(os.environ.get("FEED_TTL_SECONDS", 3600))


@dataclass
class _Cache:
    entries: set[str] = field(default_factory=set)
    fetched_at: float = 0.0
    source: str = ""


_feodo_cache: _Cache = _Cache()
_ioc_cache: _Cache = _Cache()


def _fetch_text(url: str) -> str:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "soc-center-threat-intel/1.0"},
    )
    with urllib.request.urlopen(request, timeout=20) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _lines(text: str) -> set[str]:
    result = set()
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            result.add(line.lower())
    return result


def _refresh_feodo(fetcher=_fetch_text) -> None:
    now = time.monotonic()
    if now - _feodo_cache.fetched_at < FEED_TTL_SECONDS:
        return
    try:
        text = fetcher(FEODO_URL)
        _feodo_cache.entries = _lines(text)
        _feodo_cache.fetched_at = now
        _feodo_cache.source = "feodo"
    except Exception:
        # Stale cache is better than no cache
        _feodo_cache.fetched_at = now  # back off for TTL to avoid hammering


def _load_ioc_file() -> None:
    path = os.environ.get("IOC_FILE", "")
    if not path:
        return
    now = time.monotonic()
    if now - _ioc_cache.fetched_at < FEED_TTL_SECONDS:
        return
    try:
        with open(path) as f:
            _ioc_cache.entries = _lines(f.read())
        _ioc_cache.fetched_at = now
        _ioc_cache.source = path
    except OSError:
        _ioc_cache.fetched_at = now


@dataclass
class IOCMatch:
    value: str
    feed: str
    kind: str  # "ip", "domain", "hash"


def check(value: str, *, fetcher=_fetch_text) -> list[IOCMatch]:
    """Check a single IP, domain or hash against all configured feeds.

    Returns a (possibly empty) list of matches with their source feed.
    """
    if not value:
        return []
    normalized = value.strip().lower()
    matches: list[IOCMatch] = []

    # Feodo C2 IP list
    _refresh_feodo(fetcher)
    if normalized in _feodo_cache.entries:
        kind = "ip" if _looks_like_ip(normalized) else "domain"
        matches.append(IOCMatch(value=normalized, feed="feodo", kind=kind))

    # Local IOC file
    _load_ioc_file()
    if normalized in _ioc_cache.entries:
        kind = _infer_kind(normalized)
        matches.append(IOCMatch(value=normalized, feed="local_ioc", kind=kind))

    return matches


def check_alert_iocs(alert_data: dict, *, fetcher=_fetch_text) -> list[dict]:
    """Check all IOC candidates from an alert dict.

    Returns a list of match dicts ready for storage.
    """
    candidates = []
    for key in ("source_ip", "dest_ip", "host"):
        v = alert_data.get(key)
        if v:
            candidates.append(v)

    # Extract domains from DNS title/description patterns
    for key in ("title", "description"):
        v = alert_data.get(key, "") or ""
        # Very lightweight: grab anything that looks like domain after "DNS"
        if "dns" in v.lower():
            for word in v.split():
                word = word.strip('."\'')
                if "." in word and not _looks_like_ip(word):
                    candidates.append(word)

    seen: set[str] = set()
    results = []
    for c in candidates:
        if c.lower() in seen:
            continue
        seen.add(c.lower())
        for match in check(c, fetcher=fetcher):
            results.append(
                {
                    "value": match.value,
                    "feed": match.feed,
                    "kind": match.kind,
                }
            )
    return results


def _looks_like_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _infer_kind(s: str) -> str:
    if _looks_like_ip(s):
        return "ip"
    if len(s) in (32, 40, 64):
        return "hash"
    return "domain"


def clear_cache() -> None:
    """Reset both caches (useful in tests)."""
    _feodo_cache.entries.clear()
    _feodo_cache.fetched_at = 0.0
    _ioc_cache.entries.clear()
    _ioc_cache.fetched_at = 0.0
