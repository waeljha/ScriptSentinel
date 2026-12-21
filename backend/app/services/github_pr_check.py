"""GitHub webhook verification and pull request CSP check execution."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.crypto import decrypt_secret
from app.config import Settings, get_settings
from app.db.csp_models import GitHubIntegration
from app.scanner.ssrf_guard import SSRFGuard
from app.services.csp_analyzer import CspPrAnalysisResult, analyze_csp_change

logger = structlog.get_logger(__name__)


def verify_github_signature(
    raw_body: bytes,
    *,
    signature_header: str | None,
    secret: str,
) -> bool:
    """Constant-time verification of GitHub `X-Hub-Signature-256` webhook header."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"), raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(signature_header.strip(), expected)


async def fetch_pr_combined_patch(
    *,
    repository: str,
    pr_number: int,
    github_token: str,
    ssrf_guard: SSRFGuard,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> str:
    """Fetch changed file patches for a pull request from GitHub REST API."""
    url = f"https://api.github.com/repos/{repository}/pulls/{pr_number}/files?per_page=100"
    validated = await ssrf_guard.validate_url(url)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {github_token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ScriptSentinel-CSP-Check",
    }
    async with httpx.AsyncClient(
        timeout=10.0,
        follow_redirects=False,
        transport=http_transport,
    ) as client:
        resp = await client.get(validated.normalized_url, headers=headers)
    if resp.status_code != 200:
        logger.warning(
            "github_pr_files_fetch_failed",
            repository=repository,
            pr_number=pr_number,
            status_code=resp.status_code,
        )
        return ""
    files = resp.json()
    if not isinstance(files, list):
        return ""
    patches: list[str] = []
    for f in files:
        if isinstance(f, dict) and isinstance(f.get("patch"), str):
            patches.append(f["patch"])
    return "\n".join(patches)


async def post_pr_comment(
    *,
    repository: str,
    pr_number: int,
    body_markdown: str,
    github_token: str,
    ssrf_guard: SSRFGuard,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """Post the readable CSP check Markdown report on a GitHub Pull Request."""
    url = f"https://api.github.com/repos/{repository}/issues/{pr_number}/comments"
    validated = await ssrf_guard.validate_url(url)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {github_token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ScriptSentinel-CSP-Check",
    }
    async with httpx.AsyncClient(
        timeout=10.0,
        follow_redirects=False,
        transport=http_transport,
    ) as client:
        resp = await ssrf_guard.safe_post(
            validated.normalized_url,
            json_body={"body": body_markdown},
            client=client,
            headers=headers,
            timeout=10.0,
        )
    return 200 <= resp.status_code < 300


async def handle_github_pull_request_webhook(
    session: AsyncSession,
    *,
    raw_body: bytes,
    payload: dict[str, Any],
    signature_header: str | None,
    settings: Settings | None = None,
    ssrf_guard: SSRFGuard | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[int, dict[str, Any]]:
    """Process a signed GitHub `pull_request` webhook for matching enabled project integrations."""
    cfg = settings or get_settings()
    guard = ssrf_guard or SSRFGuard(dns_timeout_seconds=cfg.ssrf_dns_timeout_seconds)

    repo_full_name = str((payload.get("repository") or {}).get("full_name") or "").strip().lower()
    action = str(payload.get("action") or "").strip().lower()
    pr_obj = payload.get("pull_request") or {}
    pr_number = pr_obj.get("number")

    if not repo_full_name:
        return 400, {"error": "missing_repository", "detail": "Repository full_name missing."}

    matched = (
        (
            await session.execute(
                select(GitHubIntegration).where(
                    GitHubIntegration.is_enabled.is_(True),
                    func.lower(GitHubIntegration.repository) == repo_full_name,
                )
            )
        )
        .scalars()
        .all()
    )
    if not matched:
        return 200, {"handled": False, "reason": "no_matching_integration"}

    # Strictly verify HMAC-SHA256 signature against each integration's own encrypted secret (no global fallback)
    verified_integrations: list[GitHubIntegration] = []
    for integration in matched:
        if not integration.webhook_secret_encrypted:
            continue
        try:
            secret = decrypt_secret(
                integration.webhook_secret_encrypted, secret_key=cfg.secret_key
            )
        except ValueError:
            continue
        if secret and verify_github_signature(
            raw_body, signature_header=signature_header, secret=secret
        ):
            verified_integrations.append(integration)

    if not verified_integrations:
        return 401, {
            "error": "invalid_github_signature",
            "detail": "Signature HMAC X-Hub-Signature-256 invalide ou secret webhook non configuré.",
        }

    if action not in {"opened", "synchronize", "reopened"} or not isinstance(pr_number, int):
        return 200, {"handled": False, "reason": f"ignored_action:{action}"}

    diff_text = ""
    comment_posted = False
    token = (cfg.github_token or "").strip()
    if token:
        diff_text = await fetch_pr_combined_patch(
            repository=repo_full_name,
            pr_number=pr_number,
            github_token=token,
            ssrf_guard=guard,
            http_transport=http_transport,
        )

    analysis: CspPrAnalysisResult = analyze_csp_change(diff_text=diff_text)
    if token:
        comment_posted = await post_pr_comment(
            repository=repo_full_name,
            pr_number=pr_number,
            body_markdown=analysis.markdown_comment,
            github_token=token,
            ssrf_guard=guard,
            http_transport=http_transport,
        )

    now = datetime.now(UTC)
    for integration in verified_integrations:
        integration.last_pr_number = pr_number
        integration.last_pr_status = analysis.verdict
        integration.last_pr_summary = analysis.summary
        integration.last_checked_at = now
        integration.updated_at = now

    await session.commit()
    return 200, {
        "handled": True,
        "repository": repo_full_name,
        "pr_number": pr_number,
        "verdict": analysis.verdict,
        "summary": analysis.summary,
        "comment_posted": comment_posted,
        "github_token_configured": bool(token),
    }
