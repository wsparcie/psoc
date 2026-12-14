"""YARA rule store + scan API.

GET    /yara/rules              — list stored rules
POST   /yara/rules              — import rule (validate + store)
PATCH  /yara/rules/{id}        — enable/disable
DELETE /yara/rules/{id}        — delete (admin)
POST   /yara/scan               — scan arbitrary text against enabled rules
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import YaraRule
from app.security import actor, client_ip, session_role
from app.yara.engine import compile_rule, scan_text
from app.config import Settings

router = APIRouter(prefix="/yara", tags=["yara"])


def _rule_dict(r: YaraRule) -> dict:
    return {
        "id": r.id,
        "name": r.name,
        "source": r.source,
        "enabled": r.enabled,
        "description": r.description,
        "tags": r.tags,
        "created_by": getattr(r, "created_by", None),
        "created_at": r.created_at.isoformat() if getattr(r, "created_at", None) else None,
    }


class ImportPayload(BaseModel):
    source: str
    description: str | None = None


class PatchPayload(BaseModel):
    enabled: bool | None = None
    description: str | None = None


class ScanPayload(BaseModel):
    text: str
    rule_ids: list[int] | None = None  # None = all enabled rules


@router.get("/rules")
def list_rules(session: Session = Depends(get_session)) -> list[dict]:
    rows = session.execute(select(YaraRule).order_by(YaraRule.id.desc())).scalars().all()
    return [_rule_dict(r) for r in rows]


@router.post("/rules", status_code=201)
def import_rule(
    payload: ImportPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    try:
        compile_rule(payload.source)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc))
    # Extract rule name from source
    import re
    m = re.search(r'rule\s+(\w+)', payload.source)
    name = m.group(1) if m else "unnamed"
    # Extract tags from YARA source (rule foo : tag1 tag2 { …)
    tm = re.search(r'rule\s+\w+\s*:\s*([\w\s]+)\{', payload.source)
    tags = tm.group(1).split() if tm else []
    rule = YaraRule(
        name=name,
        source=payload.source,
        enabled=True,
        description=payload.description,
        tags=tags,
        created_by=actor(request),
    )
    session.add(rule)
    session.commit()
    session.refresh(rule)
    write_audit(session, "yara.import", actor(request), target=name, ip=client_ip(request))
    return _rule_dict(rule)


@router.patch("/rules/{rule_id}")
def patch_rule(
    rule_id: int,
    payload: PatchPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    r = session.get(YaraRule, rule_id)
    if not r:
        raise HTTPException(404)
    if payload.enabled is not None:
        r.enabled = payload.enabled
    if payload.description is not None:
        r.description = payload.description
    session.commit()
    session.refresh(r)
    write_audit(session, "yara.patch", actor(request), target=str(rule_id),
                detail=payload.model_dump(exclude_none=True), ip=client_ip(request))
    return _rule_dict(r)


@router.delete("/rules/{rule_id}", status_code=204, response_model=None)
def delete_rule(
    rule_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    if session_role(request, Settings()) != "admin":
        raise HTTPException(403, detail="admin role required")
    r = session.get(YaraRule, rule_id)
    if not r:
        raise HTTPException(404)
    session.delete(r)
    session.commit()
    write_audit(session, "yara.delete", actor(request), target=str(rule_id), ip=client_ip(request))


@router.post("/scan")
def scan_endpoint(
    payload: ScanPayload,
    session: Session = Depends(get_session),
) -> dict:
    q = select(YaraRule).where(YaraRule.enabled == True)  # noqa: E712
    if payload.rule_ids:
        q = q.where(YaraRule.id.in_(payload.rule_ids))
    rules = session.execute(q).scalars().all()
    sources = [r.source for r in rules]
    matches = scan_text(payload.text, sources)
    return {
        "matched": len(matches) > 0,
        "matches": [
            {
                "rule": m.rule_name,
                "tags": m.tags,
                "meta": m.meta,
                "matched_strings": m.matched_strings,
            }
            for m in matches
        ],
        "rules_checked": len(sources),
    }
