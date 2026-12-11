"""Non-destructive JWT analysis. Decodes only; never verifies or cracks."""

import base64
import json
from datetime import datetime, timezone


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode(token: str) -> tuple[dict, dict]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT (expected three dot-separated parts)")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("could not decode JWT header/payload") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header/payload are not JSON objects")
    return header, payload


def analyze(token: str, *, now: datetime | None = None) -> dict:
    header, payload = decode(token)
    now = now or datetime.now(timezone.utc)
    findings: list[dict] = []

    alg = str(header.get("alg") or "")
    if alg.lower() == "none":
        findings.append(
            {
                "id": "jwt-alg-none",
                "severity": "critical",
                "title": "JWT uses alg=none",
                "detail": "The token is unsigned; anyone can forge claims.",
            }
        )
    elif alg.upper().startswith("HS"):
        findings.append(
            {
                "id": "jwt-hmac",
                "severity": "low",
                "title": f"JWT uses a symmetric algorithm ({alg})",
                "detail": "Verify the shared secret is long and random.",
            }
        )

    exp = payload.get("exp")
    if exp is None:
        findings.append(
            {
                "id": "jwt-no-exp",
                "severity": "medium",
                "title": "JWT has no expiry (exp)",
                "detail": "Tokens without expiry cannot be time-bounded.",
            }
        )
    else:
        try:
            exp_dt = datetime.fromtimestamp(float(exp), tz=timezone.utc)
        except (TypeError, ValueError, OSError):
            exp_dt = None
        if exp_dt is not None:
            if exp_dt < now:
                findings.append(
                    {
                        "id": "jwt-expired",
                        "severity": "info",
                        "title": "JWT is expired",
                        "detail": f"exp was {exp_dt.isoformat()}.",
                    }
                )
            elif exp_dt - now > _days(30):
                findings.append(
                    {
                        "id": "jwt-long-lived",
                        "severity": "low",
                        "title": "JWT lifetime exceeds 30 days",
                        "detail": f"exp is {exp_dt.isoformat()}.",
                    }
                )

    if "iss" not in payload or "aud" not in payload:
        findings.append(
            {
                "id": "jwt-no-iss-aud",
                "severity": "low",
                "title": "JWT lacks iss/aud claims",
                "detail": "Issuer/audience checks help prevent token reuse.",
            }
        )

    return {
        "header": header,
        "payload": payload,
        "findings": findings,
    }


def _days(count: int):
    from datetime import timedelta

    return timedelta(days=count)
