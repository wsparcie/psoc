"""Sigma rule YAML parser → native detection rule format.

Parses Sigma v1 and v2 YAML rules. Converts the detection section into a
simple condition tree stored as JSON (native_condition). The evaluator
(matcher.py) works against normalized alert dicts.

We handle:
  - keywords (list of strings matched against any field)
  - selection / filter maps with field: [value] patterns
  - condition: selection / selection and not filter / 1 of selection* / all of them / …
  - field modifiers: contains, startswith, endswith, re, all, cidr
"""

from __future__ import annotations

from typing import Any

import yaml  # pyyaml


class SigmaParseError(Exception):
    pass


SIGMA_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
}


def parse_sigma_yaml(text: str) -> dict[str, Any]:
    """Parse Sigma YAML text. Returns a native rule dict."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SigmaParseError(f"YAML parse error: {exc}") from exc

    if not isinstance(doc, dict):
        raise SigmaParseError("Sigma rule must be a YAML mapping")

    title = doc.get("title") or "Unnamed Sigma Rule"
    description = doc.get("description") or ""
    sigma_id = doc.get("id") or ""
    status = doc.get("status") or "experimental"
    raw_level = str(doc.get("level") or "low").lower()
    severity = SIGMA_SEVERITY_MAP.get(raw_level, "low")

    # MITRE ATT&CK
    tags = doc.get("tags") or []
    mitre_techniques = [
        t.upper().replace("ATTACK.", "")
        for t in tags
        if isinstance(t, str) and t.lower().startswith("attack.t")
    ]

    # Log source
    logsource = doc.get("logsource") or {}
    log_category = logsource.get("category") or ""
    log_product = logsource.get("product") or ""
    log_service = logsource.get("service") or ""

    # Detection
    detection = doc.get("detection")
    if not detection:
        raise SigmaParseError("Sigma rule missing 'detection' section")

    native_condition = _parse_detection(detection)

    return {
        "title": title,
        "description": description,
        "sigma_id": sigma_id,
        "status": status,
        "severity": severity,
        "mitre_techniques": mitre_techniques,
        "log_category": log_category,
        "log_product": log_product,
        "log_service": log_service,
        "native_condition": native_condition,
        "raw_sigma": doc,
    }


def _parse_detection(detection: dict) -> dict:
    """Convert Sigma detection section to a serialisable condition tree."""
    condition_expr = detection.get("condition")
    if not condition_expr:
        raise SigmaParseError("detection section missing 'condition'")

    # Build named parts (all keys except 'condition' and 'timeframe')
    parts: dict[str, Any] = {}
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        parts[key] = _parse_part(key, value)

    return {
        "condition": str(condition_expr),
        "parts": parts,
    }


def _parse_part(name: str, value: Any) -> dict:
    """Parse one detection named part into a node dict."""
    if isinstance(value, list):
        # keywords list — match any of these strings anywhere
        return {"kind": "keywords", "values": [str(v) for v in value]}

    if isinstance(value, dict):
        field_conditions: list[dict] = []
        for field, criteria in value.items():
            field_conditions.append(_parse_field(field, criteria))
        return {"kind": "fieldset", "conditions": field_conditions}

    # Scalar keyword
    return {"kind": "keywords", "values": [str(value)]}


def _parse_field(field_spec: str, criteria: Any) -> dict:
    """Parse a field: values entry, respecting modifiers."""
    # field|modifier1|modifier2 …
    parts = field_spec.split("|")
    field = parts[0]
    modifiers = set(parts[1:])

    if isinstance(criteria, list):
        values = [str(v) for v in criteria if v is not None]
    elif criteria is None:
        values = []
    else:
        values = [str(criteria)]

    return {
        "kind": "field",
        "field": field,
        "modifiers": sorted(modifiers),
        "values": values,
    }
