"""Lab-only import endpoints (imports only; no network or exploitation)."""

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.audit import write_audit
from app.db import get_session
from app.lab.ad import import_bloodhound, import_pingcastle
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
