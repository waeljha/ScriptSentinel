"""Cryptographic helpers for API keys and public audit share tokens."""

from __future__ import annotations

import hashlib
import hmac
import secrets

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
