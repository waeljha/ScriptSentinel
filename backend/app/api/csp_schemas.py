"""Pydantic v2 request/response schemas for CSP collector, triage, team alerts, and GitHub checks."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.csp_models import AlertChannelType, CspTriageStatus


class CspCollectorIngestResponse(BaseModel):
    accepted: int
    malformed: int
    ignored: int
    truncated: int
    new_groups: int


class PlatformSnippetResponse(BaseModel):
    platform: str
    title: str
    filename: str
    language: str
    description: str
    code: str


class CspCoverageSummaryResponse(BaseModel):
    observed_pages_count: int
    csp_reports_total: int
    last_csp_report_at: datetime | None = None
    last_synthetic_scan_status: str | None = None
    last_synthetic_scan_at: datetime | None = None
    coverage_disclaimer: str


class CspOverviewResponse(BaseModel):
    store_id: uuid.UUID
    store_name: str
    domain: str
    collector_url: str
    grouping_rule: str
    csp_alert_threshold: int
    csp_alert_cooldown_minutes: int
    total_reports_received: int
    total_groups: int
    open_groups: int
    active_last_24h: int
    coverage: CspCoverageSummaryResponse
    snippets: list[PlatformSnippetResponse] = Field(default_factory=list)


class CspSettingsUpdateRequest(BaseModel):
    csp_alert_threshold: int | None = Field(default=None, ge=1, le=10000)
    csp_alert_cooldown_minutes: int | None = Field(default=None, ge=1, le=10080)


class CspViolationGroupResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    store_id: uuid.UUID
    fingerprint: str
    grouping_key: str
    effective_directive: str
    violated_directive: str
    blocked_resource: str
    blocked_host: str | None = None
    disposition: str
    document_host: str | None = None
    sample_document_path: str | None = None
    sample_source_file: str | None = None
    sample_line_number: int | None = None
    sample_column_number: int | None = None
    sample_script_snippet: str | None = None
    sample_report_format: str
    status: str
    triage_notes: str | None = None
    occurrences_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    last_alerted_at: datetime | None = None
    last_alert_reason: str | None = None


class CspViolationListResponse(BaseModel):
    items: list[CspViolationGroupResponse]
    total: int
    directives: list[str] = Field(default_factory=list)


class CspViolationTriageUpdateRequest(BaseModel):
    status: CspTriageStatus | None = None
    triage_notes: str | None = Field(default=None, max_length=2000)


class CspObservedPageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    normalized_url: str
    path: str
    source: str
    violation_count: int
    first_seen_at: datetime
    last_seen_at: datetime


class CspCoverageDetailResponse(BaseModel):
    summary: CspCoverageSummaryResponse
    pages: list[CspObservedPageResponse] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Per-project Team Alert Destinations (Slack, Microsoft Teams, Generic Webhook)
# ---------------------------------------------------------------------------
class AlertDestinationCreateRequest(BaseModel):
    channel: AlertChannelType
    name: str = Field(min_length=2, max_length=120)
    target_url: str = Field(min_length=10, max_length=2048)
    signing_secret: str | None = Field(default=None, min_length=8, max_length=256)
    is_enabled: bool = True
    min_occurrences: int = Field(default=1, ge=1, le=10000)
    cooldown_minutes: int = Field(default=60, ge=1, le=10080)


class AlertDestinationUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    target_url: str | None = Field(default=None, min_length=10, max_length=2048)
    signing_secret: str | None = Field(default=None, max_length=256)
    is_enabled: bool | None = None
    min_occurrences: int | None = Field(default=None, ge=1, le=10000)
    cooldown_minutes: int | None = Field(default=None, ge=1, le=10080)


class AlertDestinationResponse(BaseModel):
    id: uuid.UUID
    store_id: uuid.UUID
    channel: str
    name: str
    target_host: str
    target_hint: str
    has_signing_secret: bool
    is_enabled: bool
    min_occurrences: int
    cooldown_minutes: int
    last_sent_at: datetime | None = None
    last_status: str | None = None
    last_error: str | None = None
    last_reason: str | None = None
    created_at: datetime
    updated_at: datetime


class AlertDestinationTestResponse(BaseModel):
    destination_id: uuid.UUID
    channel: str
    status: str
    reason: str
    http_status: int | None = None
    error: str | None = None


# ---------------------------------------------------------------------------
# GitHub Integration & Concrete CSP PR Check
# ---------------------------------------------------------------------------
class GitHubIntegrationUpsertRequest(BaseModel):
    repository: str = Field(
        min_length=3,
        max_length=255,
        pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$",
    )
    default_branch: str = Field(default="main", min_length=1, max_length=120)
    monitored_paths: list[str] = Field(
        default_factory=lambda: [
            "vercel.json",
            "netlify.toml",
            "public/_headers",
            "next.config.*",
            "**/*csp*",
        ]
    )
    webhook_secret: str | None = Field(default=None, max_length=256)
    is_enabled: bool = True


class GitHubIntegrationResponse(BaseModel):
    store_id: uuid.UUID
    configured: bool
    repository: str | None = None
    default_branch: str = "main"
    monitored_paths: list[str] = Field(default_factory=list)
    has_webhook_secret: bool = False
    is_enabled: bool = False
    webhook_url: str
    github_token_configured: bool = False
    last_pr_number: int | None = None
    last_pr_status: str | None = None
    last_pr_summary: str | None = None
    last_checked_at: datetime | None = None


class CspPrCheckRequest(BaseModel):
    base_policy: str | None = Field(default=None, max_length=16_384)
    head_policy: str | None = Field(default=None, max_length=16_384)
    diff_text: str | None = Field(default=None, max_length=128_000)
    pr_number: int | None = Field(default=None, ge=1)


class CspDirectiveDiffResponse(BaseModel):
    directive: str
    status: Literal["added", "removed", "modified"]
    added_sources: list[str] = Field(default_factory=list)
    removed_sources: list[str] = Field(default_factory=list)


class CspFindingResponse(BaseModel):
    rule_id: str
    severity: Literal["critical", "high", "medium", "low"]
    directive: str
    title: str
    detail: str
    recommendation: str


class CspPrCheckResponse(BaseModel):
    verdict: Literal["pass", "warn", "fail"]
    summary: str
    base_directives_count: int
    head_directives_count: int
    directive_changes: list[CspDirectiveDiffResponse] = Field(default_factory=list)
    findings: list[CspFindingResponse] = Field(default_factory=list)
    markdown_comment: str


class CspPatchAdditionResponse(BaseModel):
    directive: str
    source_to_add: str
    violation_group_id: str
    occurrences_count: int
    reason: str


class CspPatchManualActionResponse(BaseModel):
    directive: str
    blocked_resource: str
    violation_group_id: str
    occurrences_count: int
    recommendation: str


class CspPatchSuggestionResponse(BaseModel):
    store_id: uuid.UUID
    domain: str
    observed_mode: Literal["enforce", "report-only", "none"]
    enforce_header: str | None = None
    report_only_header: str | None = None
    reporting_endpoints: str | None = None
    captured_at: datetime | None = None
    base_policy: str
    suggested_policy: str
    has_changes: bool
    active_violations_considered: int
    already_covered_count: int
    proposed_additions: list[CspPatchAdditionResponse] = Field(default_factory=list)
    manual_actions: list[CspPatchManualActionResponse] = Field(default_factory=list)
    unified_diff: str
    analysis: CspPrCheckResponse | None = None
    pr_markdown: str
