"""Allow-list for scan targets. Default deny; exclusions always win."""

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


class OutOfScope(ValueError):
    pass


def _host(target: str) -> str:
    text = target.strip()
    if not text or text.startswith("-") or any(c.isspace() or c == "\\" for c in text):
        raise OutOfScope(f"invalid target: {target!r}")
    if "://" in text:
        text = urlsplit(text).hostname or ""
    return text.rstrip(".").lower()


def _network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _matches(host: str, entry: str) -> bool:
    entry = entry.strip().rstrip(".").lower()
    wanted, rule = _network(host), _network(entry)
    if wanted or rule:
        return bool(wanted and rule and wanted.version == rule.version and wanted.subnet_of(rule))
    if entry.startswith("*."):
        return host.endswith(entry[1:])
    return host == entry


def _touches(host: str, entry: str) -> bool:
    wanted, rule = _network(host), _network(entry.strip())
    if wanted and rule:
        return wanted.version == rule.version and wanted.overlaps(rule)
    return _matches(host, entry)


@dataclass(frozen=True)
class Scope:
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()

    def check(self, target: str) -> str:
        """Return the normalised host or network, or raise OutOfScope."""
        host = _host(target)
        if not host or any(_touches(host, e) for e in self.deny):
            raise OutOfScope(f"target not allowed: {target!r}")
        if not any(_matches(host, e) for e in self.allow):
            raise OutOfScope(f"target not allowed: {target!r}")
        return host
