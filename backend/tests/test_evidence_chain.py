"""Evidence chain signing and bundle tests (no DB, no real keys)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from app.evidence.signing import (
    generate_keypair,
    sign_bytes,
    verify_bytes,
    build_manifest,
    sign_zip,
    sha256_hex,
)


def test_generate_keypair_returns_pem():
    priv, pub = generate_keypair()
    assert b"BEGIN PRIVATE KEY" in priv
    assert b"BEGIN PUBLIC KEY" in pub


def test_sign_and_verify_roundtrip():
    priv, pub = generate_keypair()
    data = b"incident evidence data"
    sig = sign_bytes(data, priv)
    assert isinstance(sig, str)
    assert len(sig) == 128  # 64 bytes hex-encoded
    # Should not raise
    verify_bytes(data, sig, pub)


def test_verify_wrong_data_raises():
    priv, pub = generate_keypair()
    sig = sign_bytes(b"original", priv)
    with pytest.raises(ValueError):
        verify_bytes(b"tampered", sig, pub)


def test_verify_wrong_signature_raises():
    _priv, pub = generate_keypair()
    with pytest.raises(ValueError):
        verify_bytes(b"data", "aa" * 64, pub)


def test_verify_wrong_key_raises():
    priv1, _pub1 = generate_keypair()
    _priv2, pub2 = generate_keypair()
    sig = sign_bytes(b"data", priv1)
    with pytest.raises(ValueError):
        verify_bytes(b"data", sig, pub2)


def test_build_manifest_contains_hashes():
    files = {"alerts.json": b'[{"id":1}]', "audit.json": b"[]"}
    manifest_bytes = build_manifest(files)
    manifest = json.loads(manifest_bytes)
    assert "files" in manifest
    assert "alerts.json" in manifest["files"]
    assert manifest["files"]["alerts.json"] == sha256_hex(files["alerts.json"])


def test_build_manifest_sorted():
    files = {"z.json": b"z", "a.json": b"a"}
    manifest_bytes = build_manifest(files)
    manifest = json.loads(manifest_bytes)
    keys = list(manifest["files"].keys())
    assert keys == sorted(keys)


def test_sign_zip_produces_valid_signature():
    priv, pub = generate_keypair()
    zip_bytes = b"PK fake zip content"
    sig_hex = sign_zip(zip_bytes, priv)
    # sig_zip signs the SHA-256 digest of the ZIP
    digest = hashlib.sha256(zip_bytes).digest()
    verify_bytes(digest, sig_hex, pub)  # should not raise


def test_sha256_hex():
    result = sha256_hex(b"hello")
    expected = hashlib.sha256(b"hello").hexdigest()
    assert result == expected
