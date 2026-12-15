"""Cryptographic helpers for API keys and public audit share tokens."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time

API_KEY_PREFIX = "ss_live_"


def generate_public_token() -> str:
    """Generate a URL-safe 192-bit token for `/audit/{token}` shareable reports."""
    return secrets.token_urlsafe(24)


def generate_api_key() -> tuple[str, str, str]:
    """Generate a new tenant API key.

    Returns:
        (plaintext_api_key, key_prefix, sha256_hex_digest)
    """
    raw = f"{API_KEY_PREFIX}{secrets.token_urlsafe(32)}"
    prefix = raw[:16]
    digest = hash_api_key(raw)
    return raw, prefix, digest


def hash_api_key(api_key: str) -> str:
    """Return hex SHA-256 digest of a plaintext API key for storage/lookup."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def verify_api_key(api_key: str, expected_hash: str) -> bool:
    """Constant-time verification of a plaintext API key against its stored SHA-256 hash."""
    candidate = hash_api_key(api_key)
    return hmac.compare_digest(candidate, expected_hash)


def sign_local_artifact_key(
    key: str,
    *,
    secret_key: str,
    expires_at_ts: int,
) -> str:
    """Compute an HMAC-SHA256 signature binding an object key to a short-lived UNIX expiry."""
    clean_key = key.lstrip("/")
    payload = f"{clean_key}:{expires_at_ts}".encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_local_artifact_signature(
    key: str,
    *,
    secret_key: str,
    expires_at_ts: int,
    signature: str,
    now_ts: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature and expiration timestamp for a local artifact URL."""
    current = int(time.time()) if now_ts is None else now_ts
    if expires_at_ts < current:
        return False
    expected = sign_local_artifact_key(
        key,
        secret_key=secret_key,
        expires_at_ts=expires_at_ts,
    )
    return hmac.compare_digest(signature.strip().lower(), expected)
