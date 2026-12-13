"""Canary token / honeypot system.

Canary tokens are lightweight deception assets: a DNS name, URL path, or file
path that should never be accessed legitimately. When one is triggered, it
creates a HIGH alert automatically.

Tokens are stored in the database (CanaryToken model). The trigger endpoint
is an unauthenticated webhook that accepts a POST from the token's callback URL.
Canary tokens are generated with a collision-resistant identifier; the plaintext
name is never exposed in the token itself.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Severity


def generate_token_id() -> str:
    return secrets.token_urlsafe(16)


def _token_hash(token_id: str) -> str:
    return hashlib.sha256(token_id.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# In-memory registry (tokens are also written to Alert rows on trigger)
# ---------------------------------------------------------------------------

class CanaryRegistry:
    """Lightweight in-memory store for canary token definitions."""

    def __init__(self) -> None:
        self._tokens: dict[str, dict] = {}

    def register(
        self,
        *,
        name: str,
        kind: str,  # "dns", "url", "file", "port"
        description: str = "",
        owner: str = "",
    ) -> dict:
        token_id = generate_token_id()
        entry = {
            "token_id": token_id,
            "hash": _token_hash(token_id),
            "name": name,
            "kind": kind,
            "description": description,
            "owner": owner,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "triggered": False,
            "trigger_count": 0,
        }
        self._tokens[token_id] = entry
        return dict(entry)

    def list_tokens(self) -> list[dict]:
        return [dict(t) for t in self._tokens.values()]

    def trigger(
        self,
        token_id: str,
        session: Session,
        *,
        src_ip: str | None = None,
        metadata: dict | None = None,
    ) -> Alert | None:
        """Mark a token as triggered and create a HIGH alert."""
        entry = self._tokens.get(token_id)
        if entry is None:
            return None

        entry["triggered"] = True
        entry["trigger_count"] += 1
        entry["last_triggered"] = datetime.now(timezone.utc).isoformat()

        alert = Alert(
            source="canary",
            external_id=f"canary:{token_id}:{entry['trigger_count']}",
            rule_id="CANARY-001",
            title=f"Canary token triggered: {entry['name']} ({entry['kind']})",
            description=(
                f"Deception asset '{entry['name']}' (type: {entry['kind']}) was accessed. "
                f"This should never happen in normal operations. "
                f"{entry.get('description', '')}".strip()
            ),
            severity=Severity.high,
            source_ip=src_ip,
            mitre=["T1083", "T1046"],
            event_time=datetime.now(timezone.utc),
            classification="canary_trigger",
            enrichment={"canary_kind": entry["kind"], "metadata": metadata or {}},
        )
        session.add(alert)
        return alert


# Module-level singleton
_registry = CanaryRegistry()


def get_registry() -> CanaryRegistry:
    return _registry


def register_token(name: str, kind: str, **kwargs) -> dict:
    return _registry.register(name=name, kind=kind, **kwargs)


def trigger_token(
    token_id: str,
    session: Session,
    *,
    src_ip: str | None = None,
    metadata: dict | None = None,
) -> Alert | None:
    return _registry.trigger(token_id, session, src_ip=src_ip, metadata=metadata)


def list_tokens() -> list[dict]:
    return _registry.list_tokens()
