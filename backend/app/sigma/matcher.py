"""Sigma rule matcher — evaluates a native_condition tree against an alert dict.

The alert dict is the normalized format produced by our parsers
(source, title, description, source_ip, dest_ip, raw, …).

Supports:
  condition: selection
  condition: selection and not filter
  condition: 1 of selection*
  condition: all of them
  field modifiers: contains, startswith, endswith, re, all, cidr
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any


def _field_value(alert: dict, field: str) -> list[str]:
    """Get all string values for a field from an alert dict (flat + raw)."""
    # Direct top-level match
    direct = alert.get(field)
    if direct is not None:
        return [str(direct)]
    # Try raw sub-dict
    raw = alert.get("raw") or {}
    raw_val = raw.get(field)
    if raw_val is not None:
        return [str(raw_val)]
    # Flatten all values for wildcard / keywords match
    return []


def _all_text(alert: dict) -> str:
    """Concatenate all text values from the alert for keyword search."""
    parts = []
    for key, val in alert.items():
        if key == "raw":
            for v in (alert.get("raw") or {}).values():
                parts.append(str(v))
        elif val is not None:
            parts.append(str(val))
    return " ".join(parts).lower()


def _match_value(actual: list[str], criteria_value: str, modifiers: set[str]) -> bool:
    cv = criteria_value.lower()
    for av in actual:
        av_lower = av.lower()
        if "re" in modifiers:
            if re.search(criteria_value, av, re.IGNORECASE):
                return True
        elif "cidr" in modifiers:
            try:
                net = ipaddress.ip_network(criteria_value, strict=False)
                addr = ipaddress.ip_address(av)
                if addr in net:
                    return True
            except ValueError:
                pass
        elif "contains" in modifiers:
            if cv in av_lower:
                return True
        elif "startswith" in modifiers:
            if av_lower.startswith(cv):
                return True
        elif "endswith" in modifiers:
            if av_lower.endswith(cv):
                return True
        else:
            # Exact match; Sigma wildcards * and ?
            pattern = re.escape(cv).replace(r"\*", ".*").replace(r"\?", ".")
            if re.fullmatch(pattern, av_lower):
                return True
    return False


def _eval_field(alert: dict, node: dict) -> bool:
    field = node["field"]
    modifiers = set(node.get("modifiers") or [])
    values = node.get("values") or []
    actual = _field_value(alert, field)

    if not values:
        # field exists check
        return bool(actual)

    if "all" in modifiers:
        return all(_match_value(actual, v, modifiers - {"all"}) for v in values)
    return any(_match_value(actual, v, modifiers) for v in values)


def _eval_part(alert: dict, part: dict) -> bool:
    kind = part.get("kind")
    if kind == "keywords":
        text = _all_text(alert)
        return any(kw.lower() in text for kw in part.get("values", []))
    if kind == "fieldset":
        return all(_eval_field(alert, cond) for cond in part.get("conditions", []))
    if kind == "field":
        return _eval_field(alert, part)
    return False


def _resolve_name(condition: str, parts: dict[str, dict], alert: dict) -> bool | None:
    """Try to resolve a bare name or wildcard pattern like 'selection*'."""
    if "*" in condition:
        prefix = condition.replace("*", "")
        matching = [k for k in parts if k.startswith(prefix)]
        return any(_eval_part(alert, parts[k]) for k in matching)
    if condition in parts:
        return _eval_part(alert, parts[condition])
    return None


def matches(native_condition: dict, alert: dict) -> bool:
    """Return True if the alert matches the native_condition tree."""
    parts = native_condition.get("parts") or {}
    condition = (native_condition.get("condition") or "").strip()

    # Simple: single name
    r = _resolve_name(condition, parts, alert)
    if r is not None:
        return r

    # "1 of <pattern>"
    m = re.fullmatch(r"1 of (\S+)", condition)
    if m:
        prefix = m.group(1).replace("*", "")
        targets = [k for k in parts if k.startswith(prefix)]
        return any(_eval_part(alert, parts[k]) for k in targets)

    # "all of them"
    if condition == "all of them":
        return all(_eval_part(alert, p) for p in parts.values())

    # "1 of them"
    if condition == "1 of them":
        return any(_eval_part(alert, p) for p in parts.values())

    # "X and not Y" / "X and Y" / "X or Y"
    if " and not " in condition:
        left_expr, right_expr = condition.split(" and not ", 1)
        left = _resolve_name(left_expr.strip(), parts, alert)
        right = _resolve_name(right_expr.strip(), parts, alert)
        if left is not None and right is not None:
            return left and not right

    if " and " in condition:
        tokens = re.split(r"\band\b", condition)
        results = [_resolve_name(t.strip(), parts, alert) for t in tokens]
        if all(r is not None for r in results):
            return all(r for r in results)  # type: ignore[arg-type]

    if " or " in condition:
        tokens = re.split(r"\bor\b", condition)
        results = [_resolve_name(t.strip(), parts, alert) for t in tokens]
        if any(r is not None for r in results):
            return any(r for r in results if r is not None)

    return False
