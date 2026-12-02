"""Optional upstream HTTP proxy (Caido/Burp) for web tools.

Read at call time so operators can change it without a code change, and so tests
can toggle it safely.
"""

import os


def upstream_proxy() -> str | None:
    value = os.environ.get("UPSTREAM_PROXY")
    return value.strip() if value and value.strip() else None


def proxy_args(flag: str) -> list[str]:
    proxy = upstream_proxy()
    return [flag, proxy] if proxy else []
