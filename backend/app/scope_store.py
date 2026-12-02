"""Compile stored scope entries into an ``app.scope.Scope`` policy."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Scope, ScopeKind
from app.scope import Scope as ScopePolicy


def policy_from_session(session: Session) -> ScopePolicy:
    entries = session.execute(select(Scope)).scalars().all()
    allow = tuple(e.value for e in entries if e.kind == ScopeKind.allow)
    deny = tuple(e.value for e in entries if e.kind == ScopeKind.deny)
    return ScopePolicy(allow=allow, deny=deny)
