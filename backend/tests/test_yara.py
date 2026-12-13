"""YARA engine tests (pure-Python fallback; no yara C extension needed)."""

from __future__ import annotations

import sys
import types
import pytest

# Force fallback by hiding yara extension before import
sys.modules.setdefault("yara", None)  # type: ignore

from app.yara.engine import compile_rule, scan_text, _fallback_scan, _extract_strings


RULE_A = r"""
rule DetectWebshell : webshell
{
    meta:
        description = "Simple webshell keyword"
    strings:
        $s1 = "eval(base64_decode"
        $s2 = "system("
    condition:
        any of them
}
"""

RULE_B = r"""
rule DetectMimikatz : credential_access
{
    strings:
        $s1 = "sekurlsa"
        $s2 = "lsadump"
    condition:
        any of them
}
"""


def test_compile_valid_rule():
    # Should not raise
    result = compile_rule(RULE_A)
    assert "rule" in result


def test_compile_invalid_rule():
    with pytest.raises(ValueError):
        compile_rule("this is not a rule")


def test_extract_strings():
    strings = _extract_strings(RULE_A)
    assert "s1" in strings
    assert "eval(base64_decode" in strings["s1"]


def test_scan_match():
    matches = scan_text("eval(base64_decode(something))", [RULE_A])
    assert len(matches) == 1
    assert matches[0].rule_name == "DetectWebshell"


def test_scan_no_match():
    matches = scan_text("harmless log line", [RULE_A, RULE_B])
    assert matches == []


def test_scan_multiple_rules_one_match():
    matches = scan_text("sekurlsa::logonpasswords", [RULE_A, RULE_B])
    assert len(matches) == 1
    assert matches[0].rule_name == "DetectMimikatz"


def test_scan_multiple_matches():
    matches = scan_text("sekurlsa lsadump eval(base64_decode x)", [RULE_A, RULE_B])
    names = {m.rule_name for m in matches}
    assert "DetectMimikatz" in names
    assert "DetectWebshell" in names


def test_scan_empty_sources():
    matches = scan_text("anything", [])
    assert matches == []


def test_scan_matched_strings_populated():
    matches = scan_text("eval(base64_decode(x))", [RULE_A])
    assert len(matches[0].matched_strings) > 0


def test_fallback_scan_returns_none_on_no_strings():
    rule = "rule empty { condition: true }"
    result = _fallback_scan("text", rule)
    assert result is None
