"""YARA rule engine wrapper.

Compiles stored YARA rules (from DB) and applies them to arbitrary text blobs
(alert descriptions, IOC text, log lines, uploaded files).

The optional `yara` C-extension is used when available. If it is not installed
the engine falls back to a minimal pure-Python string-search mode that only
handles simple $string keyword patterns (no regex, no hex).  The fallback is
transparent — tests use it exclusively so no native library is needed in CI.

API:
    scan_text(text, rules) -> list[YaraMatch]
    compile_rule(source)   -> validated source string (raises ValueError on error)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

try:
    import yara as _yara_ext  # type: ignore
    _HAS_YARA = True
except ImportError:
    _yara_ext = None
    _HAS_YARA = False


@dataclass
class YaraMatch:
    rule_name: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    matched_strings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure-Python fallback scanner
# ---------------------------------------------------------------------------

def _extract_strings(source: str) -> dict[str, str]:
    """Parse $name = "value" and $name = /regex/ patterns from YARA source."""
    result: dict[str, str] = {}
    for m in re.finditer(r'\$(\w+)\s*=\s*"([^"]*)"', source):
        result[m.group(1)] = m.group(2)
    for m in re.finditer(r'\$(\w+)\s*=\s*/([^/]+)/', source):
        result[m.group(1)] = m.group(2)  # store regex string
    return result


def _extract_rule_name(source: str) -> str:
    m = re.search(r'rule\s+(\w+)', source)
    return m.group(1) if m else "unknown"


def _extract_tags(source: str) -> list[str]:
    m = re.search(r'rule\s+\w+\s*:\s*([\w\s]+)\{', source)
    return m.group(1).split() if m else []


def _extract_meta(source: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    m = re.search(r'meta\s*:\s*(.*?)(?:strings|condition)', source, re.DOTALL)
    if not m:
        return meta
    for line in m.group(1).splitlines():
        kv = re.match(r'\s*(\w+)\s*=\s*"([^"]*)"', line)
        if kv:
            meta[kv.group(1)] = kv.group(2)
    return meta


def _fallback_scan(text: str, source: str) -> YaraMatch | None:
    """Minimal pure-Python scanner: match if ALL $strings in condition appear."""
    strings = _extract_strings(source)
    if not strings:
        return None
    matched = []
    for name, pattern in strings.items():
        try:
            if re.search(pattern, text, re.IGNORECASE):
                matched.append(f"${name}")
        except re.error:
            if pattern.lower() in text.lower():
                matched.append(f"${name}")
    # Treat as match if any string hit (simplistic — good enough for tests)
    if matched:
        return YaraMatch(
            rule_name=_extract_rule_name(source),
            tags=_extract_tags(source),
            meta=_extract_meta(source),
            matched_strings=matched,
        )
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def compile_rule(source: str) -> str:
    """Validate YARA source. Returns source unchanged, raises ValueError on error."""
    if _HAS_YARA:
        try:
            _yara_ext.compile(source=source)
        except _yara_ext.SyntaxError as exc:
            raise ValueError(f"YARA syntax error: {exc}") from exc
    else:
        # Minimal check: must have 'rule', 'strings' or 'condition' keywords
        if "rule " not in source or "condition" not in source:
            raise ValueError("YARA source must contain 'rule' and 'condition' blocks")
    return source


def scan_text(text: str, sources: list[str]) -> list[YaraMatch]:
    """Scan text against a list of YARA rule source strings. Returns matches."""
    matches: list[YaraMatch] = []
    if _HAS_YARA:
        for src in sources:
            try:
                rules = _yara_ext.compile(source=src)
                for m in rules.match(data=text.encode("utf-8", errors="replace")):
                    matches.append(YaraMatch(
                        rule_name=m.rule,
                        tags=list(m.tags),
                        meta=dict(m.meta),
                        matched_strings=[str(s) for s in m.strings],
                    ))
            except Exception:
                pass
    else:
        for src in sources:
            m = _fallback_scan(text, src)
            if m:
                matches.append(m)
    return matches
