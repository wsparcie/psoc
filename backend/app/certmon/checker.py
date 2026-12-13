"""TLS certificate expiry checker.

check_cert(host, port) connects via TLS and reads the certificate's
notAfter date.  Returns CertInfo dataclass.
No scope check here — callers must scope-check before calling.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class CertInfo:
    host: str
    port: int
    subject_cn: str | None
    issuer: str | None
    not_after: datetime | None
    not_before: datetime | None
    days_remaining: int | None
    expired: bool
    san: list[str]
    error: str | None = None


def check_cert(host: str, port: int = 443, timeout: int = 10) -> CertInfo:
    """Connect to host:port and retrieve TLS certificate details."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we want expiry even for self-signed
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except Exception as exc:
        return CertInfo(host=host, port=port, subject_cn=None, issuer=None,
                        not_after=None, not_before=None, days_remaining=None,
                        expired=False, san=[], error=str(exc))

    # Parse subject CN
    subject = dict(x[0] for x in cert.get("subject", []))
    cn = subject.get("commonName")
    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
    issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName")

    # SANs
    san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]

    # Dates
    fmt = r"%b %d %H:%M:%S %Y %Z"
    not_after: datetime | None = None
    not_before: datetime | None = None
    if "notAfter" in cert:
        try:
            not_after = datetime.strptime(cert["notAfter"], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if "notBefore" in cert:
        try:
            not_before = datetime.strptime(cert["notBefore"], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    now = datetime.now(timezone.utc)
    days_remaining = (not_after - now).days if not_after else None
    expired = (not_after is not None and not_after < now)

    return CertInfo(host=host, port=port, subject_cn=cn, issuer=issuer,
                    not_after=not_after, not_before=not_before,
                    days_remaining=days_remaining, expired=expired, san=san)
