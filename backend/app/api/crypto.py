"""Authenticated encryption (`cryptography` AES-256-GCM) and secret masking helpers.

Envelopes:
- `v2:<base64url>` (current): AES-256-GCM with HKDF-SHA256 derived 256-bit key,
  96-bit random nonce, and `b"v2"` associated data.
- `v1:<base64url>` (legacy read-only compatibility): previous HMAC-CTR envelope so
  pre-existing encrypted rows remain transparently readable without downtime.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CSP_INGEST_TOKEN_PREFIX = "csp_in_"
_ENVELOPE_V1 = "v1"
_ENVELOPE_V2 = "v2"
_V2_HKDF_SALT = b"scriptsentinel:secret-hkdf:v2"
_V2_HKDF_INFO = b"scriptsentinel:aes-256-gcm:v2"


def generate_csp_ingest_token() -> tuple[str, str]:
    """Generate a high-entropy project-scoped CSP collector token and its SHA-256 hash."""
    raw = f"{CSP_INGEST_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    digest = hash_csp_ingest_token(raw)
    return raw, digest


def hash_csp_ingest_token(token: str) -> str:
    """Return hex SHA-256 digest of a CSP collector token for indexed DB lookup."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def _derive_v2_aes_key(secret_key: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_V2_HKDF_SALT,
        info=_V2_HKDF_INFO,
    )
    return hkdf.derive(secret_key.encode("utf-8"))


def _derive_v1_subkeys(secret_key: str) -> tuple[bytes, bytes]:
    master = secret_key.encode("utf-8")
    enc_key = hmac.new(master, b"scriptsentinel:secret-enc:v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"scriptsentinel:secret-mac:v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _v1_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    remaining = length
    while remaining > 0:
        ctr_bytes = counter.to_bytes(4, "big")
        block = hmac.new(enc_key, nonce + ctr_bytes, hashlib.sha256).digest()
        blocks.append(block[:remaining])
        remaining -= len(block)
        counter += 1
    return b"".join(blocks)


def encrypt_secret(plaintext: str, *, secret_key: str) -> str:
    """Encrypt a secret string using AES-256-GCM into a versioned `v2:` envelope."""
    key = _derive_v2_aes_key(secret_key)
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), _ENVELOPE_V2.encode("ascii"))
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_ENVELOPE_V2}:{encoded}"


def _decrypt_v1(encoded: str, *, secret_key: str) -> str:
    raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Truncated v1 secret envelope.")
    nonce = raw[:16]
    mac = raw[16:48]
    ciphertext = raw[48:]
    enc_key, mac_key = _derive_v1_subkeys(secret_key)
    expected_mac = hmac.new(
        mac_key, _ENVELOPE_V1.encode("ascii") + nonce + ciphertext, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Encrypted secret MAC verification failed.")
    stream = _v1_keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))
    return plaintext.decode("utf-8")


def _decrypt_v2(encoded: str, *, secret_key: str) -> str:
    raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    if len(raw) < 28:  # 12-byte nonce + 16-byte GCM tag minimum
        raise ValueError("Truncated v2 secret envelope.")
    nonce = raw[:12]
    ciphertext = raw[12:]
    key = _derive_v2_aes_key(secret_key)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, _ENVELOPE_V2.encode("ascii"))
    except InvalidTag as exc:
        raise ValueError("Encrypted secret authentication tag verification failed.") from exc
    return plaintext.decode("utf-8")


def decrypt_secret(envelope: str, *, secret_key: str) -> str:
    """Decrypt and authenticate a `v2:` (AES-256-GCM) or legacy `v1:` secret envelope."""
    if not envelope or ":" not in envelope:
        raise ValueError("Invalid encrypted secret envelope.")
    version, encoded = envelope.split(":", 1)
    try:
        if version == _ENVELOPE_V2:
            return _decrypt_v2(encoded, secret_key=secret_key)
        if version == _ENVELOPE_V1:
            return _decrypt_v1(encoded, secret_key=secret_key)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Malformed encrypted secret envelope.") from exc
    raise ValueError(f"Unsupported secret envelope version: {version}")


def is_encrypted_envelope(value: str | None) -> bool:
    """Return True if `value` is already wrapped in a `v1:` or `v2:` secret envelope."""
    if not value:
        return False
    return value.startswith((f"{_ENVELOPE_V2}:", f"{_ENVELOPE_V1}:"))


def encrypt_optional_webhook(url: str | None, *, secret_key: str) -> str | None:
    """Encrypt a webhook URL for storage at rest (idempotent if already encrypted)."""
    cleaned = (url or "").strip()
    if not cleaned:
        return None
    if is_encrypted_envelope(cleaned):
        return cleaned
    return encrypt_secret(cleaned, secret_key=secret_key)


def decrypt_optional_webhook(stored: str | None, *, secret_key: str) -> str | None:
    """Decrypt a stored webhook URL (supports encrypted `v2:`/`v1:` or legacy plaintext)."""
    cleaned = (stored or "").strip()
    if not cleaned:
        return None
    if is_encrypted_envelope(cleaned):
        return decrypt_secret(cleaned, secret_key=secret_key)
    return cleaned


def mask_webhook_url(url: str) -> tuple[str, str]:
    """Return (hostname, masked_preview) without exposing webhook tokens or query params."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "unknown").lower()
    scheme = parsed.scheme.lower() or "https"
    path = parsed.path or ""
    tail = path[-4:] if len(path) >= 8 else ""
    hint = f"{scheme}://{host}/…{tail}" if tail else f"{scheme}://{host}/…"
    return host, hint


def mask_optional_webhook(stored: str | None, *, secret_key: str) -> str | None:
    """Decrypt a stored webhook URL if needed and return a safe masked display preview."""
    if not stored or not stored.strip():
        return None
    try:
        plain = decrypt_optional_webhook(stored, secret_key=secret_key)
    except ValueError:
        return "https://webhook.configured/…"
    if not plain:
        return None
    _, hint = mask_webhook_url(plain)
    return hint
