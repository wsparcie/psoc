"""Lab-only import endpoints (imports only; no network or exploitation)."""

import os

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.lab.ad import import_bloodhound, import_pingcastle
from app.lab.binary import import_capa, import_yara
from app.lab.wifi import import_networks
from app.lab.password_audit import (
    ApprovalRequired,
    HashcatCracker,
    MissingKey,
    run_audit,
)
from app.scope import OutOfScope
from app.security import actor, client_ip

router = APIRouter(tags=["lab"])


class BloodhoundIn(BaseModel):
    nodes: list[dict]


class PingCastleIn(BaseModel):
    rules: list[dict]


@router.post("/ad/import/bloodhound")
def bloodhound(
    payload: BloodhoundIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    count = import_bloodhound(session, payload.nodes)
    write_audit(
        session,
        "ad.import.bloodhound",
        actor(request),
        detail={"imported": count},
        ip=client_ip(request),
    )
    session.commit()
    return {"imported": count}


@router.post("/ad/import/pingcastle")
def pingcastle(
    payload: PingCastleIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    count = import_pingcastle(session, payload.rules)
    write_audit(
        session,
        "ad.import.pingcastle",
        actor(request),
        detail={"imported": count},
        ip=client_ip(request),
    )
    session.commit()
    return {"imported": count}


class PasswordAuditIn(BaseModel):
    target: str
    hashes: list[str]
    approved: bool = False


@router.post("/password-audit")
def password_audit(
    payload: PasswordAuditIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    key = os.environ.get("AUDIT_ENCRYPTION_KEY")
    if not key:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AUDIT_ENCRYPTION_KEY is not configured",
        )
    cracker = getattr(request.app.state, "password_cracker", None) or HashcatCracker()
    try:
        audit, cracked = run_audit(
            session,
            target=payload.target,
            hashes=payload.hashes,
            approved=payload.approved,
            approved_by=actor(request),
            cracker=cracker,
            key=key,
        )
    except ApprovalRequired as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except MissingKey as exc:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except OutOfScope as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="target not allowed"
        ) from exc
    write_audit(
        session,
        "password_audit.run",
        actor(request),
        target=audit.target,
        detail={"audit_id": audit.id, "cracked": cracked},
        ip=client_ip(request),
    )
    session.commit()
    return {"id": audit.id, "status": audit.status, "cracked": cracked}


class WifiIn(BaseModel):
    networks: list[dict]


@router.post("/wifi/import")
def wifi_import(
    payload: WifiIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    counts = import_networks(session, payload.networks)
    write_audit(
        session,
        "wifi.import",
        actor(request),
        detail=counts,
        ip=client_ip(request),
    )
    session.commit()
    return counts


class CapaIn(BaseModel):
    report: dict


class YaraIn(BaseModel):
    matches: list[dict]


@router.post("/binary/import/capa")
def capa_import(
    payload: CapaIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    count = import_capa(session, payload.report)
    write_audit(
        session, "binary.import.capa", actor(request), detail={"imported": count},
        ip=client_ip(request),
    )
    session.commit()
    return {"imported": count}


@router.post("/binary/import/yara")
def yara_import(
    payload: YaraIn,
    request: Request,
    session: Session = Depends(get_session),
) -> dict:
    count = import_yara(session, payload.matches)
    write_audit(
        session, "binary.import.yara", actor(request), detail={"imported": count},
        ip=client_ip(request),
    )
    session.commit()
    return {"imported": count}
