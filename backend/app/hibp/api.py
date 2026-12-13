"""HIBP password breach check API.

POST /hibp/check-password
  Body: {"password": "..."}
  Returns: {"pwned_count": N, "hash_prefix": "ABCDE", "checked": true}

The plain-text password is never stored, logged, or returned. Only the
k-anonymity hash prefix (first 5 hex chars) and breach count are returned.
"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.hibp.pwned import check_password

router = APIRouter(prefix="/hibp", tags=["hibp"])


class CheckPayload(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class CheckResponse(BaseModel):
    pwned_count: int
    hash_prefix: str
    checked: bool


@router.post("/check-password", response_model=CheckResponse)
def check_password_endpoint(payload: CheckPayload) -> CheckResponse:
    """Check a password against the HIBP Pwned Passwords k-anonymity API.

    Only the first 5 hex chars of the SHA-1 hash are sent to HIBP.
    The plain-text password is never stored or logged.
    """
    result = check_password(payload.password)
    return CheckResponse(
        pwned_count=result.pwned_count,
        hash_prefix=result.hash_prefix,
        checked=result.checked,
    )
