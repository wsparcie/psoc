"""Container image scanning (Trivy wrapper) tests."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch, MagicMock

import pytest

from app.trivy.scanner import scan_image, TrivyVuln


_TRIVY_JSON = json.dumps({
    "Results": [
        {
            "Target": "alpine:3.18",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2023-9999",
                    "PkgName": "openssl",
                    "InstalledVersion": "1.1.1t",
                    "FixedVersion": "1.1.1u",
                    "Severity": "HIGH",
                    "Title": "OpenSSL buffer overflow",
                    "CVSS": {"nvd": {"V3Score": 7.5}},
                },
                {
                    "VulnerabilityID": "CVE-2023-8888",
                    "PkgName": "zlib",
                    "InstalledVersion": "1.2.13",
                    "FixedVersion": None,
                    "Severity": "CRITICAL",
                    "Title": None,
                    "CVSS": {},
                },
            ],
        }
    ]
})


def _mock_run(returncode: int, stdout: bytes, stderr: bytes = b""):
    result = MagicMock()
    result.returncode = returncode
    result.stdout = stdout
    result.stderr = stderr
    return result


def test_scan_image_parses_vulns():
    with patch("subprocess.run", return_value=_mock_run(0, _TRIVY_JSON.encode())):
        vulns = scan_image("alpine:3.18")
    assert len(vulns) == 2
    assert any(v.vuln_id == "CVE-2023-9999" and v.severity == "high" for v in vulns)
    assert any(v.vuln_id == "CVE-2023-8888" and v.severity == "critical" for v in vulns)


def test_scan_image_cvss_extracted():
    with patch("subprocess.run", return_value=_mock_run(0, _TRIVY_JSON.encode())):
        vulns = scan_image("alpine:3.18")
    openssl = next(v for v in vulns if v.vuln_id == "CVE-2023-9999")
    assert openssl.cvss_score == 7.5


def test_scan_image_no_vulns():
    empty = json.dumps({"Results": [{"Target": "scratch", "Vulnerabilities": None}]})
    with patch("subprocess.run", return_value=_mock_run(0, empty.encode())):
        vulns = scan_image("scratch")
    assert vulns == []


def test_scan_image_trivy_not_found():
    with patch("subprocess.run", side_effect=FileNotFoundError()):
        with pytest.raises(RuntimeError, match="trivy binary not found"):
            scan_image("alpine:3.18")


def test_scan_image_bad_exit():
    with patch("subprocess.run", return_value=_mock_run(2, b"", b"fatal error")):
        with pytest.raises(RuntimeError, match="trivy exited 2"):
            scan_image("alpine:3.18")


def test_scan_image_invalid_json():
    with patch("subprocess.run", return_value=_mock_run(0, b"not json")):
        with pytest.raises(RuntimeError, match="not valid JSON"):
            scan_image("alpine:3.18")
