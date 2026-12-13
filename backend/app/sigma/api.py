"""Sigma rule import and management API.

Endpoints:
  GET  /sigma/rules           — list rules (operator+)
  POST /sigma/rules/import    — import YAML text (operator+)
  GET  /sigma/rules/{id}      — get rule (operator+)
  PATCH /sigma/rules/{id}     — enable/disable (operator+)
  DELETE /sigma/rules/{id}    — delete (admin only)
  POST /sigma/rules/{id}/test — evaluate rule against an alert dict (operator+)
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.models import SigmaRule
from app.security import actor, client_ip, session_role
from app.sigma.matcher import matches
from app.sigma.parser import SigmaParseError, parse_sigma_yaml

router = APIRouter(prefix="/sigma/rules", tags=["sigma"])


def _rule_dict(r: SigmaRule) -> dict:
    return {
        "id": r.id,
        "sigma_id": r.sigma_id,
        "title": r.title,
        "description": r.description,
        "severity": r.severity,
        "status": r.status,
        "log_category": r.log_category,
        "log_product": r.log_product,
        "log_service": r.log_service,
        "mitre_techniques": r.mitre_techniques or [],
        "enabled": r.enabled,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


class ImportPayload(BaseModel):
    yaml_text: str


class PatchPayload(BaseModel):
    enabled: bool | None = None
    title: str | None = None


class TestPayload(BaseModel):
    alert: dict  # normalized alert dict to test against


@router.get("")
def list_rules(
    enabled: bool | None = None,
    severity: str | None = None,
    limit: int = 500,
    session: Session = Depends(get_session),
) -> list[dict]:
    q = select(SigmaRule).order_by(SigmaRule.id.desc()).limit(limit)
    if enabled is not None:
        q = q.where(SigmaRule.enabled == enabled)
    if severity:
        q = q.where(SigmaRule.severity == severity)
    return [_rule_dict(r) for r in session.execute(q).scalars().all()]


@router.post("/import", status_code=201)
def import_rule(
    payload: ImportPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    try:
        parsed = parse_sigma_yaml(payload.yaml_text)
    except SigmaParseError as exc:
        raise HTTPException(422, detail=str(exc)) from exc

    # Upsert by sigma_id if present
    sigma_id = parsed.get("sigma_id") or None
    existing = None
    if sigma_id:
        existing = session.execute(
            select(SigmaRule).where(SigmaRule.sigma_id == sigma_id)
        ).scalar_one_or_none()

    if existing:
        for field in ("title", "description", "severity", "status",
                      "log_category", "log_product", "log_service",
                      "mitre_techniques", "native_condition", "raw_sigma"):
            setattr(existing, field, parsed.get(field))
        existing.updated_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(existing)
        write_audit(session, "sigma.update", actor(request), target=str(existing.id),
                    detail={"title": existing.title}, ip=client_ip(request))
        return _rule_dict(existing)

    rule = SigmaRule(
        sigma_id=sigma_id,
        title=parsed["title"],
        description=parsed.get("description"),
        severity=parsed.get("severity", "low"),
        status=parsed.get("status", "experimental"),
        log_category=parsed.get("log_category"),
        log_product=parsed.get("log_product"),
        log_service=parsed.get("log_service"),
        mitre_techniques=parsed.get("mitre_techniques", []),
        native_condition=parsed["native_condition"],
        raw_sigma=parsed.get("raw_sigma"),
        enabled=True,
        created_at=datetime.now(timezone.utc),
    )
    session.add(rule)
    session.commit()
    session.refresh(rule)
    write_audit(session, "sigma.import", actor(request), target=str(rule.id),
                detail={"title": rule.title}, ip=client_ip(request))
    return _rule_dict(rule)


@router.get("/{rule_id}")
def get_rule(rule_id: int, session: Session = Depends(get_session)) -> dict:
    r = session.get(SigmaRule, rule_id)
    if not r:
        raise HTTPException(404)
    return _rule_dict(r)


@router.patch("/{rule_id}")
def patch_rule(
    rule_id: int,
    payload: PatchPayload,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    r = session.get(SigmaRule, rule_id)
    if not r:
        raise HTTPException(404)
    if payload.enabled is not None:
        r.enabled = payload.enabled
    if payload.title is not None:
        r.title = payload.title
    r.updated_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(r)
    write_audit(session, "sigma.patch", actor(request), target=str(rule_id),
                detail=payload.model_dump(exclude_none=True), ip=client_ip(request))
    return _rule_dict(r)


@router.delete("/{rule_id}", status_code=204, response_model=None)
def delete_rule(
    rule_id: int,
    request: Request,
    session: Session = Depends(get_session),
) -> None:
    from app.config import Settings
    settings = Settings()
    if session_role(request, settings) != "admin":
        raise HTTPException(403, detail="admin role required")
    r = session.get(SigmaRule, rule_id)
    if not r:
        raise HTTPException(404)
    session.delete(r)
    session.commit()
    write_audit(session, "sigma.delete", actor(request), target=str(rule_id), ip=client_ip(request))


@router.post("/{rule_id}/test")
def test_rule(
    rule_id: int,
    payload: TestPayload,
    session: Session = Depends(get_session),
) -> dict:
    r = session.get(SigmaRule, rule_id)
    if not r:
        raise HTTPException(404)
    hit = matches(r.native_condition, payload.alert)
    return {"rule_id": rule_id, "title": r.title, "matched": hit}
