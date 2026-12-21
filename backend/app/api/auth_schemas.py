"""Pydantic v2 schemas for cookie-session authentication, recovery, and scoped API keys."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import PlanTier

UserRoleLiteral = Literal["owner", "member", "viewer"]
ApiKeyScopeLiteral = Literal["full", "ci:pr_check"]


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    name: str
    role: UserRoleLiteral
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime


class AuthRegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    email: str = Field(min_length=5, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=8, max_length=128)
    plan: PlanTier = PlanTier.FREE
    alert_email: str | None = Field(
        default=None, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    )
    slack_webhook_url: str | None = Field(default=None, max_length=2048)
    turnstile_token: str | None = Field(default=None, max_length=4096)


class AuthLoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=1, max_length=128)


class AuthMagicLinkRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthMagicLinkResponse(BaseModel):
    sent: bool = True
    detail: str


class AuthMagicLinkVerifyRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str | None = Field(default=None, min_length=8, max_length=128)


class AuthLogoutResponse(BaseModel):
    logged_out: bool = True


def _default_ci_scopes() -> list[ApiKeyScopeLiteral]:
    return ["ci:pr_check"]


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scopes: list[ApiKeyScopeLiteral] = Field(default_factory=_default_ci_scopes, min_length=1)


class ApiKeyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    key_prefix: str
    scopes: list[str]
    is_active: bool
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    created_at: datetime


class ApiKeyCreateResponse(ApiKeyResponse):
    """Returned once upon key creation or rotation with the plaintext API key."""

    api_key: str


class TenantBrandingUpdateRequest(BaseModel):
    """Agency white-label branding configuration (HTTPS SSRF-validated logo + hex accent)."""

    brand_logo_url: str | None = Field(default=None, max_length=2048)
    brand_accent_color: str | None = Field(default=None, max_length=32)


TeamInviteRoleLiteral = Literal["member", "viewer"]


class TeamMemberInviteRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    name: str = Field(min_length=2, max_length=200)
    role: TeamInviteRoleLiteral = "member"


class TeamMemberUpdateRequest(BaseModel):
    role: UserRoleLiteral | None = None
    is_active: bool | None = None


class TeamMemberInviteResponse(BaseModel):
    member: UserProfileResponse
    magic_link_sent: bool = True
    magic_link_preview: str | None = None
