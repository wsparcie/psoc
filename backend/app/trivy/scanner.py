"""Trivy container image scanner wrapper.

Calls `trivy image --format json --quiet <image>` as a subprocess.
Never uses shell=True — arguments passed as a list (AGENTS.md rule 4).
Trivy output is treated as untrusted data (AGENTS.md rule 5).

Returns list[TrivyVuln] dataclasses.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Any


@dataclass
class TrivyVuln:
    image: str
    vuln_id: str
    pkg_name: str
    installed_version: str
    fixed_version: str | None
    severity: str
    title: str | None
    description: str | None
    cvss_score: float | None


def scan_image(image: str, trivy_bin: str = "trivy") -> list[TrivyVuln]:
    """Run Trivy against an image reference; return parsed vulnerabilities."""
    args = [trivy_bin, "image", "--format", "json", "--quiet", "--no-progress", image]
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            timeout=300,
        )
    except FileNotFoundError:
        raise RuntimeError(f"trivy binary not found: {trivy_bin}")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"trivy scan timed out for {image}")

    if result.returncode not in (0, 1):
        stderr = result.stderr.decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"trivy exited {result.returncode}: {stderr}")

    try:
        data: Any = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"trivy output not valid JSON: {exc}")

    vulns: list[TrivyVuln] = []
    for target in data.get("Results", []):
        for v in target.get("Vulnerabilities") or []:
            cvss: float | None = None
            scores = v.get("CVSS") or {}
            for src in scores.values():
                v3 = src.get("V3Score")
                if v3 is not None:
                    cvss = float(v3)
                    break
            vulns.append(TrivyVuln(
                image=image,
                vuln_id=str(v.get("VulnerabilityID", "")),
                pkg_name=str(v.get("PkgName", "")),
                installed_version=str(v.get("InstalledVersion", "")),
                fixed_version=v.get("FixedVersion"),
                severity=str(v.get("Severity", "UNKNOWN")).lower(),
                title=v.get("Title"),
                description=v.get("Description"),
                cvss_score=cvss,
            ))
    return vulns
