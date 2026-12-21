"""Cryptographic helpers for API keys, passwords, session cookies, and share tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

API_KEY_PREFIX = "ss_live_"
CI_API_KEY_PREFIX = "ss_ci_"
SESSION_TOKEN_PREFIX = "ss_sess_"
MAGIC_LINK_PREFIX = "ss_ml_"

_PBKDF2_SCHEME = "pbkdf2_sha256"
_PBKDF2_ITERATIONS = 600_000


def generate_public_token() -> str:
    """Generate a URL-safe 192-bit token for `/audit/{token}` shareable reports."""
    return secrets.token_urlsafe(24)


def generate_api_key(*, prefix: str = API_KEY_PREFIX) -> tuple[str, str, str]:
    """Generate a new tenant or CI-scoped API key.

    Returns:
        (plaintext_api_key, key_prefix, sha256_hex_digest)
    """
    raw = f"{prefix}{secrets.token_urlsafe(32)}"
    display_prefix = raw[:16]
    digest = hash_api_key(raw)
    return raw, display_prefix, digest


def hash_api_key(api_key: str) -> str:
    """Return hex SHA-256 digest of a plaintext API key for storage/lookup."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def verify_api_key(api_key: str, expected_hash: str) -> bool:
    """Constant-time verification of a plaintext API key against its stored SHA-256 hash."""
    candidate = hash_api_key(api_key)
    return hmac.compare_digest(candidate, expected_hash)


def hash_password(password: str, *, iterations: int = _PBKDF2_ITERATIONS) -> str:
    """Hash a user password using PBKDF2-HMAC-SHA256 with a 128-bit random salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    hash_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"{_PBKDF2_SCHEME}${iterations}${salt_b64}${hash_b64}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    """Constant-time PBKDF2-HMAC-SHA256 password verification."""
    if not stored_hash or not password:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != _PBKDF2_SCHEME:
        return False
    try:
        iterations = int(parts[1])
        salt = base64.urlsafe_b64decode(parts[2].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[3].encode("ascii"))
    except (ValueError, TypeError):
        return False
    if iterations < 10_000:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def generate_session_token() -> tuple[str, str]:
    """Generate an opaque HttpOnly session token and its SHA-256 lookup hash."""
    raw = f"{SESSION_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    return raw, hash_token(raw)


def generate_magic_link_token() -> tuple[str, str]:
    """Generate a single-use 256-bit magic-link token and its SHA-256 lookup hash."""
    raw = f"{MAGIC_LINK_PREFIX}{secrets.token_urlsafe(32)}"
    return raw, hash_token(raw)


def hash_token(raw_token: str) -> str:
    """Return hex SHA-256 digest of a session or magic-link token."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def sign_local_artifact_key(
    key: str,
    *,
    secret_key: str,
    expires_at_ts: int,
) -> str:
    """Compute an HMAC-SHA256 signature binding an object key to a short-lived UNIX expiry."""
    clean_key = key.lstrip("/")
    payload = f"{clean_key}:{expires_at_ts}".encode()
    return hmac.new(secret_key.encode(), payload, hashlib.sha256).hexdigest()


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
