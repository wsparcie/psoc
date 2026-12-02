"""Report download endpoints."""

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.db import get_session
from app.reports.markdown import build_markdown
from app.reports.pdf import build_pdf

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/findings.md")
def findings_markdown(session: Session = Depends(get_session)) -> Response:
    return Response(
        content=build_markdown(session),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=findings.md"},
    )


@router.get("/findings.pdf")
def findings_pdf(session: Session = Depends(get_session)) -> Response:
    return Response(
        content=build_pdf(session),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=findings.pdf"},
    )
