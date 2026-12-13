"""Have I Been Pwned password breach check using k-anonymity (Pwned Passwords).

The plain-text password is NEVER sent to the API. We send only the first 5
hex chars of its SHA-1 hash and check the returned suffix list locally.

Usage:
    result = check_password("hunter2")
    if result.pwned_count > 0:
        ...

No secrets are stored or logged: only the hash prefix is in transit, the
suffix and count are discarded immediately after the check.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import httpx

PWNED_URL = "https://api.pwnedpasswords.com/range/{prefix}"
_TIMEOUT = 10.0
_USER_AGENT = "soc-center-hibp"


@dataclass(frozen=True)
class PwnedResult:
    """Result of a k-anonymity password check."""
    hash_prefix: str          # first 5 hex chars of the SHA-1 hash
    pwned_count: int          # 0 = not found in any known breach
    checked: bool = True      # False if the API call failed


def _sha1(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_password(password: str) -> PwnedResult:
    """Check a plain-text password against HaveIBeenPwned.

    Only the first 5 hex chars of the SHA-1 hash are sent over the network.
    Returns PwnedResult(pwned_count=0) if not found or if the API is unavailable.
    """
    full_hash = _sha1(password)
    prefix = full_hash[:5]
    suffix = full_hash[5:]
    try:
        resp = httpx.get(
            PWNED_URL.format(prefix=prefix),
            timeout=_TIMEOUT,
            headers={"User-Agent": _USER_AGENT, "Add-Padding": "true"},
        )
        resp.raise_for_status()
        for line in resp.text.splitlines():
            if ":" not in line:
                continue
            line_suffix, _, count_str = line.partition(":")
            if line_suffix.strip().upper() == suffix:
                return PwnedResult(hash_prefix=prefix, pwned_count=int(count_str.strip()))
        return PwnedResult(hash_prefix=prefix, pwned_count=0)
    except Exception:
        return PwnedResult(hash_prefix=prefix, pwned_count=0, checked=False)
