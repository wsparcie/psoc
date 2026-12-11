"""Generate safe, non-destructive proof-of-concept plans for a finding.

Nothing here executes or exploits. It produces a human-readable verification
plan and a suggested command; execution stays behind the existing verification
flow (allow-listed, scope-checked, per-step approval).
"""

import shlex
from urllib.parse import urlsplit

from app.models import Finding

VERIFY_TOOLS = ("httpx", "dnsx", "nmap", "nuclei")


def _target(finding: Finding) -> str | None:
    if finding.asset is not None:
        return finding.asset.value
    return finding.location


def _host(target: str) -> str:
    text = target if "://" in target else f"https://{target}"
    return urlsplit(text).hostname or target


def build_poc(finding: Finding) -> dict:
    target = _target(finding)
    title = (finding.title or "").lower()
    plan: list[dict] = []
    auto = False

    if target and any(word in title for word in ("tls", "ssl", "certificate")):
        host = _host(target)
        plan.append(
            {
                "id": "tls-handshake",
                "kind": "read-only",
                "description": "Inspect the TLS handshake and certificate chain.",
                "command": (
                    f"openssl s_client -connect {shlex.quote(host)}:443 "
                    f"-servername {shlex.quote(host)} </dev/null"
                ),
            }
        )
    elif target and any(word in title for word in ("header", "csp", "hsts", "cookie")):
        plan.append(
            {
                "id": "http-headers",
                "kind": "read-only",
                "description": "Fetch response headers and inspect security headers.",
                "command": f"curl -sSI {shlex.quote(target)}",
            }
        )
        auto = True
    elif "sql" in title or "injection" in title:
        plan.append(
            {
                "id": "manual-injection",
                "kind": "manual",
                "description": (
                    "Reproduce the injection manually in an authorised, isolated "
                    "environment; do not attempt automated exploitation."
                ),
                "command": finding.reproduction or "",
            }
        )
    elif finding.cve:
        plan.append(
            {
                "id": "cve-template",
                "kind": "scan",
                "description": "Run non-destructive nuclei templates for the CVE.",
                "command": (
                    f"nuclei -u {shlex.quote(target or '')} -tags cve "
                    "-severity critical,high,medium"
                ),
            }
        )
        auto = True
    elif target:
        plan.append(
            {
                "id": "service-probe",
                "kind": "scan",
                "description": "Confirm the service and version, then re-check the finding.",
                "command": f"httpx -u {shlex.quote(target)} -tech-detect",
            }
        )
        auto = True

    references = []
    if finding.reproduction:
        references = [
            line.strip()
            for line in finding.reproduction.splitlines()
            if line.strip().startswith("http")
        ]

    if finding.cve:
        references.append(f"https://nvd.nist.gov/vuln/detail/{finding.cve}")

    return {
        "finding_id": finding.id,
        "title": finding.title,
        "cve": finding.cve,
        "target": target,
        "auto_verifiable": auto,
        "allowed_tools": list(VERIFY_TOOLS),
        "steps": plan,
        "references": references,
        "note": (
            "PoC plans are non-destructive. Any execution must go through the "
            "verification flow: allow-listed tools, scope check, and per-step "
            "human approval. Exploitation is never automated."
        ),
    }
