"""Centralized application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed configuration for ScriptSentinel API, Scanner, and Worker."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Core runtime
    environment: str = Field(default="development")
    log_level: str = Field(default="INFO")
    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000)
    frontend_url: str = Field(default="http://localhost:3000")
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:3001",
            "http://127.0.0.1:3001",
        ]
    )

    # Security / Auth / Anti-Abuse
    secret_key: str = Field(default="dev-insecure-secret-key-replace-in-prod")
    jwt_algorithm: str = Field(default="HS256")
    jwt_expire_minutes: int = Field(default=10080)
    sentry_dsn: str | None = Field(default=None)
    turnstile_secret_key: str | None = Field(default=None)
    turnstile_verify_url: str = Field(
        default="https://challenges.cloudflare.com/turnstile/v0/siteverify"
    )
    public_audit_rate_limit_per_ip: int = Field(default=10, ge=1)
    public_audit_rate_limit_per_domain: int = Field(default=5, ge=1)
    public_audit_rate_window_seconds: int = Field(default=3600, ge=10)
    public_audit_dedup_ttl_seconds: int = Field(default=900, ge=0)
    public_audit_token_ttl_days: int = Field(default=7, ge=1)
    signed_artifact_ttl_seconds: int = Field(default=900, ge=60)

    # Database & Redis
    database_url: str = Field(
        default="postgresql+asyncpg://sentinel:sentinel_dev_password@localhost:5432/scriptsentinel"
    )
    redis_url: str = Field(default="redis://localhost:6379/0")
    taskiq_enabled: bool = Field(default=False)
    taskiq_in_memory: bool = Field(default=False)

    # Object Storage (MinIO / Cloudflare R2 / Local filesystem fallback)
    storage_backend: Literal["s3", "local"] = Field(default="s3")
    local_storage_dir: Path = Field(default=Path("./.local_storage"))
    s3_endpoint_url: str = Field(default="http://localhost:9000")
    s3_public_url: str = Field(default="http://localhost:9000/scriptsentinel")
    s3_access_key_id: str = Field(default="minioadmin")
    s3_secret_access_key: str = Field(default="minioadmin_dev_password")
    s3_bucket_name: str = Field(default="scriptsentinel")
    s3_region: str = Field(default="auto")

    # Playwright Scanner & Memory Limits
    playwright_headless: bool = Field(default=True)
    browser_recycle_after_runs: int = Field(default=50, ge=1)
    max_concurrent_browser_contexts: int = Field(default=2, ge=1, le=8)
    store_lock_ttl_seconds: int = Field(default=300, ge=30)
    scan_navigation_timeout_ms: int = Field(default=30_000, ge=1_000)
    scan_action_timeout_ms: int = Field(default=12_000, ge=1_000)
    scan_artifacts_dir: Path = Field(default=Path("./.scan_artifacts"))
    ssrf_dns_timeout_seconds: float = Field(default=5.0, gt=0.1)

    # Viewport definitions (Mobile 390x844 & Desktop 1280x800)
    mobile_viewport_width: int = Field(default=390)
    mobile_viewport_height: int = Field(default=844)
    desktop_viewport_width: int = Field(default=1280)
    desktop_viewport_height: int = Field(default=800)

    # Visual diff threshold
    ssim_anomaly_threshold: float = Field(default=0.92, ge=0.0, le=1.0)

    # Event-driven AI layer
    ai_model: str = Field(default="openai/gpt-4o-mini")
    openai_api_key: str | None = Field(default=None)
    anthropic_api_key: str | None = Field(default=None)
    gemini_api_key: str | None = Field(default=None)
    ai_timeout_seconds: float = Field(default=10.0, gt=1.0)

    # Notifications
    resend_api_key: str | None = Field(default=None)
    alert_from_email: str = Field(default="alerts@scriptsentinel.io")
    default_slack_webhook_url: str | None = Field(default=None)

    # Stripe Billing
    stripe_secret_key: str | None = Field(default=None)
    stripe_webhook_secret: str | None = Field(default=None)
    stripe_price_starter: str = Field(default="price_starter_39eur")
    stripe_price_professional: str = Field(default="price_professional_89eur")
    stripe_price_agency: str = Field(default="price_agency_229eur")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
