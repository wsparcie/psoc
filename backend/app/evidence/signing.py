"""Ed25519 signing helpers for evidence chain integrity.

Provides:
    generate_keypair()         — generate a fresh Ed25519 keypair (PEM bytes)
    sign_bytes(data, priv_pem) — sign arbitrary bytes; returns hex signature
    verify_bytes(data, sig_hex, pub_pem) — verify; raises ValueError if invalid
    build_manifest(files)      — build a JSON manifest with SHA-256 hashes
    sign_zip(zip_bytes, priv_pem) — sign a ZIP archive; returns sig_hex

The private key PEM must be provided by the caller (from env or vault) and is
never stored here.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (private_key_pem, public_key_pem) for a fresh Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _load_private_key(priv_pem: bytes) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(priv_pem, password=None)  # type: ignore[return-value]


def _load_public_key(pub_pem: bytes) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(pub_pem)  # type: ignore[return-value]


def sign_bytes(data: bytes, priv_pem: bytes) -> str:
    """Sign data with Ed25519 private key. Returns hex-encoded signature."""
    priv = _load_private_key(priv_pem)
    sig = priv.sign(data)
    return sig.hex()


def verify_bytes(data: bytes, sig_hex: str, pub_pem: bytes) -> None:
    """Verify Ed25519 signature. Raises ValueError if invalid."""
    pub = _load_public_key(pub_pem)
    try:
        sig = bytes.fromhex(sig_hex)
        pub.verify(sig, data)
    except Exception as exc:
        raise ValueError(f"signature verification failed: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_manifest(files: dict[str, bytes]) -> bytes:
    """Build a JSON manifest of filename → SHA-256 hex.  Returns UTF-8 bytes."""
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": {name: sha256_hex(content) for name, content in sorted(files.items())},
    }
    return json.dumps(manifest, indent=2).encode()


def sign_zip(zip_bytes: bytes, priv_pem: bytes) -> str:
    """Sign the SHA-256 digest of a ZIP archive. Returns hex-encoded signature."""
    digest = hashlib.sha256(zip_bytes).digest()
    return sign_bytes(digest, priv_pem)


def _get_signing_key() -> bytes:
    """Load the Ed25519 private key PEM from EVIDENCE_SIGNING_KEY env var."""
    import os
    key = os.environ.get("EVIDENCE_SIGNING_KEY", "")
    if not key:
        raise ValueError("EVIDENCE_SIGNING_KEY env var not set")
    return key.encode() if isinstance(key, str) else key
