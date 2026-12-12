"""Minimal, dependency-light OpenID Connect (authorization code) support.

Only RS256 ID tokens are accepted; the signature is verified against the
provider JWKS, and iss/aud/exp/nonce are checked. The transport is injectable so
the flow can be unit-tested without a real provider.
"""

import base64
import json
import secrets
from datetime import datetime, timezone
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api_scan.http import default_fetcher
from app.config import Settings
from app.models import Role, User


class OIDCError(RuntimeError):
    pass


def _decode(segment: str) -> bytes:
    padding_len = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding_len)


def _int(segment: str) -> int:
    return int.from_bytes(_decode(segment), "big")


def _transport(transport):
    return transport or default_fetcher


def discover(settings: Settings, transport=None) -> dict:
    transport = _transport(transport)
    url = settings.oidc_issuer + "/.well-known/openid-configuration"
    response = transport(url, "GET", None, None)
    if response.status != 200:
        raise OIDCError(f"OIDC discovery failed ({response.status})")
    try:
        data = json.loads(response.text)
    except json.JSONDecodeError as exc:
        raise OIDCError("OIDC discovery returned invalid JSON") from exc
    for key in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not data.get(key):
            raise OIDCError(f"OIDC discovery missing {key}")
    return data


def authorization_url(
    settings: Settings, discovery: dict, state: str, nonce: str
) -> str:
    params = {
        "response_type": "code",
        "client_id": settings.oidc_client_id,
        "redirect_uri": settings.oidc_redirect_uri,
        "scope": settings.oidc_scopes,
        "state": state,
        "nonce": nonce,
    }
    endpoint = discovery["authorization_endpoint"]
    separator = "&" if "?" in endpoint else "?"
    return endpoint + separator + urlencode(params)


def new_state() -> str:
    return secrets.token_urlsafe(24)


def exchange_code(settings: Settings, discovery: dict, code: str, transport=None) -> dict:
    transport = _transport(transport)
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": settings.oidc_client_id,
        "redirect_uri": settings.oidc_redirect_uri,
    }
    if settings.oidc_client_secret:
        form["client_secret"] = settings.oidc_client_secret
    response = transport(
        discovery["token_endpoint"],
        "POST",
        {"Content-Type": "application/x-www-form-urlencoded"},
        None,
        form=form,
    )
    if response.status != 200:
        raise OIDCError(f"token exchange failed ({response.status})")
    try:
        data = json.loads(response.text)
    except json.JSONDecodeError as exc:
        raise OIDCError("token endpoint returned invalid JSON") from exc
    return data


def verify_id_token(
    settings: Settings,
    discovery: dict,
    token: str,
    *,
    nonce: str | None,
    transport=None,
) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise OIDCError("invalid id_token")
    header = json.loads(_decode(parts[0]))
    payload = json.loads(_decode(parts[1]))
    if header.get("alg") != "RS256":
        raise OIDCError("only RS256 ID tokens are accepted")

    transport = _transport(transport)
    jwks_response = transport(discovery["jwks_uri"], "GET", None, None)
    if jwks_response.status != 200:
        raise OIDCError("could not fetch JWKS")
    keys = json.loads(jwks_response.text).get("keys") or []
    key_data = _select_key(keys, header.get("kid"))
    if key_data is None:
        raise OIDCError("no matching JWKS key")
    public_key = rsa.RSAPublicNumbers(
        _int(key_data["e"]), _int(key_data["n"])
    ).public_key()

    signing_input = f"{parts[0]}.{parts[1]}".encode()
    try:
        public_key.verify(
            _decode(parts[2]), signing_input, padding.PKCS1v15(), hashes.SHA256()
        )
    except Exception as exc:  # cryptography raises InvalidSignature
        raise OIDCError("id_token signature is invalid") from exc

    now = datetime.now(timezone.utc).timestamp()
    issuer = discovery.get("issuer")
    if issuer and payload.get("iss") != issuer and payload.get("iss") != settings.oidc_issuer:
        raise OIDCError("id_token issuer mismatch")
    audience = payload.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    if settings.oidc_client_id not in audiences:
        raise OIDCError("id_token audience mismatch")
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or exp < now:
        raise OIDCError("id_token is expired or has no exp")
    if nonce is not None and payload.get("nonce") != nonce:
        raise OIDCError("id_token nonce mismatch")
    return payload


def _select_key(keys: list[dict], kid) -> dict | None:
    rsa_keys = [key for key in keys if key.get("kty") == "RSA" and key.get("n")]
    if kid is not None:
        for key in rsa_keys:
            if key.get("kid") == kid:
                return key
        return None
    return rsa_keys[0] if len(rsa_keys) == 1 else None


def role_from_claims(settings: Settings, claims: dict) -> Role:
    groups = claims.get(settings.oidc_groups_claim) or []
    if isinstance(groups, str):
        groups = [groups]
    if settings.oidc_admin_group and settings.oidc_admin_group in groups:
        return Role.admin
    if settings.oidc_operator_group and settings.oidc_operator_group in groups:
        return Role.operator
    try:
        return Role(settings.oidc_default_role)
    except ValueError:
        return Role.viewer


def upsert_user(session: Session, settings: Settings, claims: dict) -> User:
    subject = str(claims.get("sub") or "")
    if not subject:
        raise OIDCError("id_token has no subject")
    user = session.execute(
        select(User).where(User.provider == "oidc", User.subject == subject)
    ).scalar_one_or_none()
    email = claims.get("email")
    display = claims.get("name") or claims.get("preferred_username")
    if user is not None:
        user.email = email or user.email
        user.display_name = display or user.display_name
        if not user.active:
            raise OIDCError("account is disabled")
        return user

    username = str(
        claims.get("preferred_username")
        or claims.get("email")
        or f"oidc:{subject}"
    )[:64]
    candidate = username
    suffix = 1
    while session.execute(
        select(User).where(User.username == candidate)
    ).scalar_one_or_none() is not None:
        suffix += 1
        candidate = f"{username[:56]}#{suffix}"
    user = User(
        username=candidate,
        role=role_from_claims(settings, claims),
        active=True,
        provider="oidc",
        subject=subject,
        email=email,
        display_name=display,
    )
    session.add(user)
    return user

