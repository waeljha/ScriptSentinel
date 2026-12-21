"""RGPD/ePrivacy-compliant free-trial enforcement for anonymous public Shopify audits.

Enforces strictly 1 free demo audit per visitor using minimal technical signals only:
1. Client IP address (normalized IPv4 / loopback / IPv6 /64 prefix, HMAC-hashed).
2. Signed technical `HttpOnly` cookie (`ss_trial_id`, HMAC-verified and HMAC-hashed).

Zero browser/WebGL/GPU hardware fingerprinting is collected or stored.
Runs that ended with `status == "error"` do not burn the user's single free audit.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from datetime import UTC, datetime

from fastapi import Request, Response
from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import AuditRun, PublicAuditTrial
from app.scanner.models import ScanStatus

TRIAL_COOKIE_NAME = "ss_trial_id"
TRIAL_COOKIE_MAX_AGE_SECONDS = 365 * 24 * 3600


class FreeTrialExhaustedError(Exception):
    """Raised when an anonymous visitor has already consumed their 1 free demo audit."""

    def __init__(
        self,
        *,
        existing_public_token: str,
        existing_store_domain: str,
        existing_report_url: str,
    ) -> None:
        self.existing_public_token = existing_public_token
        self.existing_store_domain = existing_store_domain
        self.existing_report_url = existing_report_url
        super().__init__(
            "Votre audit gratuit de démonstration (1 analyse Shopify offerte par utilisateur) "
            f"a déjà été utilisé pour {existing_store_domain}."
        )


def normalize_client_ip(raw_ip: str | None) -> str:
    """Normalize IPv4, IPv4-mapped IPv6, loopback, and IPv6 /64 prefixes."""
    cleaned = (raw_ip or "").strip().lower().strip("[]")
    if not cleaned or cleaned == "unknown":
        return "unknown"
    # Strip optional IPv4:port suffix
    if cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return "127.0.0.1"

    if isinstance(addr, ipaddress.IPv6Address):
        net = ipaddress.ip_network(f"{addr.compressed}/64", strict=False)
        return f"{net.network_address.compressed}/64"

    return addr.compressed


def hash_trial_signal(namespace: str, raw_value: str | None, secret_key: str) -> str | None:
    """Return deterministic HMAC-SHA256 hex digest for a trial anti-abuse signal."""
    if not raw_value:
        return None
    normalized = raw_value.strip().lower()
    if len(normalized) < 4 or normalized == "unknown":
        return None
    msg = f"ss-trial:{namespace}:{normalized}".encode()
    return hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _sign_cookie_token(raw_token: str, secret_key: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"),
        f"ss-trial-cookie:{raw_token}".encode(),
        hashlib.sha256,
    ).hexdigest()[:24]


def issue_signed_trial_cookie(secret_key: str) -> tuple[str, str]:
    """Generate a new `(cookie_value, cookie_token_hash)` pair."""
    raw_token = secrets.token_urlsafe(24)
    signature = _sign_cookie_token(raw_token, secret_key)
    cookie_value = f"{raw_token}.{signature}"
    token_hash = hash_trial_signal("cookie", raw_token, secret_key)
    assert token_hash is not None
    return cookie_value, token_hash


def extract_verified_cookie_hash(request: Request, secret_key: str) -> str | None:
    """Validate `ss_trial_id` cookie HMAC and return its stored hash, or None."""
    cookie_val = request.cookies.get(TRIAL_COOKIE_NAME)
    if not cookie_val or "." not in cookie_val:
        return None
    raw_token, provided_sig = cookie_val.rsplit(".", 1)
    if len(raw_token) < 12 or len(provided_sig) != 24:
        return None
    expected_sig = _sign_cookie_token(raw_token, secret_key)
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None
    return hash_trial_signal("cookie", raw_token, secret_key)


def set_trial_cookie(response: Response, cookie_value: str, settings: Settings) -> None:
    """Attach the long-lived signed HttpOnly trial cookie to a FastAPI response."""
    response.set_cookie(
        key=TRIAL_COOKIE_NAME,
        value=cookie_value,
        max_age=TRIAL_COOKIE_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=settings.environment == "production",
        path="/",
    )


async def find_existing_trial(
    session: AsyncSession,
    *,
    settings: Settings,
    client_ip: str,
    cookie_token_hash: str | None = None,
) -> PublicAuditTrial | None:
    """Return the latest non-error trial claim matching IP or signed technical cookie."""
    norm_ip = normalize_client_ip(client_ip)
    ip_hash = hash_trial_signal("ip", norm_ip, settings.secret_key)

    clauses = []
    if ip_hash:
        clauses.append(PublicAuditTrial.ip_hash == ip_hash)
    if cookie_token_hash:
        clauses.append(PublicAuditTrial.cookie_token_hash == cookie_token_hash)

    if not clauses:
        return None

    stmt = (
        select(PublicAuditTrial)
        .join(AuditRun, PublicAuditTrial.run_id == AuditRun.id)
        .where(
            AuditRun.status != ScanStatus.ERROR.value,
            or_(*clauses),
        )
        .order_by(desc(PublicAuditTrial.created_at))
        .limit(1)
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def record_trial_claim(
    session: AsyncSession,
    *,
    settings: Settings,
    run: AuditRun,
    client_ip: str,
    cookie_token_hash: str,
) -> PublicAuditTrial:
    """Persist a free-trial claim bound strictly to hashed IP and technical HttpOnly cookie."""
    norm_ip = normalize_client_ip(client_ip)
    ip_hash = hash_trial_signal("ip", norm_ip, settings.secret_key) or hash_trial_signal(
        "ip", "fallback-unknown", settings.secret_key
    )
    assert ip_hash is not None

    claim = PublicAuditTrial(
        run_id=run.id,
        public_token=run.public_token,
        store_domain=run.store_domain,
        ip_hash=ip_hash,
        fingerprint_hash=None,
        gpu_hash=None,
        cookie_token_hash=cookie_token_hash,
        created_at=datetime.now(UTC),
    )
    session.add(claim)
    await session.commit()
    return claim
