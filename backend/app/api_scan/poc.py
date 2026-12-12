"""Generate safe, non-destructive proof-of-concept plans for a finding.

A small curated library maps well-known CVEs and finding classes to a safe
verification template and suggested command. Nothing here executes or exploits:
execution stays behind the existing verification flow (allow-listed,
scope-checked, per-step human approval).
"""

import shlex
from urllib.parse import urlsplit

from app.models import Finding

VERIFY_TOOLS = ("httpx", "dnsx", "nmap", "nuclei")

# Safe checks for specific CVEs. Commands are suggestions; no exploitation.
CVE_LIBRARY: dict[str, dict] = {
    "CVE-2021-44228": {
        "id": "cve-log4shell",
        "kind": "scan",
        "tool": "nuclei",
        "description": "Detect Log4j versions with non-destructive templates (no JNDI/OAST callback).",
        "command": "nuclei -u {target} -tags log4j -severity critical,high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    },
    "CVE-2014-0160": {
        "id": "cve-heartbleed",
        "kind": "scan",
        "tool": "nuclei",
        "description": "Check for the Heartbleed exposure with a read-only template.",
        "command": "nuclei -u {target} -tags heartbleed",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"],
    },
    "CVE-2021-41773": {
        "id": "cve-apache-traversal",
        "kind": "manual",
        "tool": None,
        "description": "Path traversal; reproduce manually in an isolated environment, do not fuzz broadly.",
        "command": "",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
    },
    "CVE-2021-42013": {
        "id": "cve-apache-traversal-2",
        "kind": "manual",
        "tool": None,
        "description": "Path traversal; reproduce manually in an isolated environment, do not fuzz broadly.",
        "command": "",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-42013"],
    },
    "CVE-2023-44487": {
        "id": "cve-http2-rapid-reset",
        "kind": "manual",
        "tool": None,
        "description": "HTTP/2 Rapid Reset is a denial-of-service class; do not test against production.",
        "command": "",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
    },
}


def _target(finding: Finding) -> str | None:
    if finding.asset is not None:
        return finding.asset.value
    return finding.location


def _host(target: str) -> str:
    text = target if "://" in target else f"https://{target}"
    return urlsplit(text).hostname or target


def _step(step_id: str, kind: str, description: str, command: str) -> dict:
    return {
        "id": step_id,
        "kind": kind,
        "description": description,
        "command": command,
    }


def build_poc(finding: Finding) -> dict:
    target = _target(finding)
    title = (finding.title or "").lower()
    plan: list[dict] = []
    recommended_tool: str | None = None
    auto = False
    library_refs: list[str] = []

    entry = CVE_LIBRARY.get((finding.cve or "").upper())
    if entry is not None:
        command = entry["command"].format(target=shlex.quote(target or ""))
        plan.append(
            _step(entry["id"], entry["kind"], entry["description"], command)
        )
        recommended_tool = entry.get("tool")
        auto = recommended_tool in VERIFY_TOOLS
        library_refs = entry.get("references", [])
    elif target and any(word in title for word in ("tls", "ssl", "certificate")):
        host = _host(target)
        plan.append(
            _step(
                "tls-handshake",
                "read-only",
                "Inspect the TLS handshake and certificate chain.",
                f"openssl s_client -connect {shlex.quote(host)}:443 "
                f"-servername {shlex.quote(host)} </dev/null",
            )
        )
    elif target and any(word in title for word in ("header", "csp", "hsts", "cookie")):
        plan.append(
            _step(
                "http-headers",
                "read-only",
                "Fetch response headers and inspect security headers.",
                f"curl -sSI {shlex.quote(target)}",
            )
        )
        recommended_tool = "httpx"
        auto = True
    elif "sql" in title or "injection" in title:
        plan.append(
            _step(
                "manual-injection",
                "manual",
                "Reproduce the injection manually in an authorised, isolated "
                "environment; do not attempt automated exploitation.",
                finding.reproduction or "",
            )
        )
    elif finding.cve:
        plan.append(
            _step(
                "cve-template",
                "scan",
                "Run non-destructive nuclei templates for the CVE.",
                f"nuclei -u {shlex.quote(target or '')} -tags cve "
                "-severity critical,high,medium",
            )
        )
        recommended_tool = "nuclei"
        auto = True
    elif target:
        plan.append(
            _step(
                "service-probe",
                "scan",
                "Confirm the service and version, then re-check the finding.",
                f"httpx -u {shlex.quote(target)} -tech-detect",
            )
        )
        recommended_tool = "httpx"
        auto = True

    references = [
        line.strip()
        for line in (finding.reproduction or "").splitlines()
        if line.strip().startswith("http")
    ]
    if finding.cve:
        references.append(f"https://nvd.nist.gov/vuln/detail/{finding.cve}")
    references.extend(library_refs)
    references = list(dict.fromkeys(references))

    return {
        "finding_id": finding.id,
        "title": finding.title,
        "cve": finding.cve,
        "target": target,
        "auto_verifiable": auto,
        "recommended_tool": recommended_tool,
        "allowed_tools": list(VERIFY_TOOLS),
        "steps": plan,
        "references": references,
        "note": (
            "PoC plans are non-destructive. Any execution must go through the "
            "verification flow: allow-listed tools, scope check, and per-step "
            "human approval. Exploitation is never automated."
        ),
    }
