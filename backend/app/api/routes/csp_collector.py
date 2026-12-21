"""Public token-scoped CSP collector endpoint & signed GitHub webhook receiver."""

from __future__ import annotations

import json
from typing import Annotated, Any

import structlog
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.csp_schemas import CspCollectorIngestResponse
from app.api.deps import (
    db_session_dep,
    get_csp_rate_limiter,
    get_ssrf_guard,
    get_team_alert_service,
)
from app.config import Settings, get_settings
from app.db.session import get_db_manager
from app.scanner.ssrf_guard import SSRFGuard
from app.services.csp_collector import (
    CspCollectorRateLimiter,
    ingest_csp_reports,
    resolve_store_by_ingest_token,
)
from app.services.github_pr_check import handle_github_pull_request_webhook
from app.services.public_audit_guard import extract_client_ip
from app.services.team_alerts import TeamAlertService, dispatch_csp_alerts_background
from app.worker.tasks import dispatch_csp_alerts_task

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["csp-collector"])

_COLLECTOR_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
}


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Stream request body up to `max_bytes` so oversized payloads are rejected early."""
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Payload exceeds maximum allowed size ({max_bytes} bytes).",
        )
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Payload exceeds maximum allowed size ({max_bytes} bytes).",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.options("/api/v1/csp/collect/{ingest_token}")
async def csp_collector_preflight(ingest_token: str) -> Response:
    """Answer browser CORS preflight checks for Reporting API (`report-to`) submissions."""
    _ = ingest_token
    return Response(status_code=status.HTTP_204_NO_CONTENT, headers=_COLLECTOR_CORS_HEADERS)


@router.post(
    "/api/v1/csp/collect/{ingest_token}",
    response_model=CspCollectorIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def collect_csp_report(
    ingest_token: str,
    background_tasks: BackgroundTasks,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    rate_limiter: Annotated[CspCollectorRateLimiter, Depends(get_csp_rate_limiter)],
    alert_service: Annotated[TeamAlertService, Depends(get_team_alert_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspCollectorIngestResponse:
    """Accept `report-uri` and `report-to` CSP violation reports for the token-matched project.

    Security invariants:
    - Project association relies strictly on the secret URL token (never on `document-uri`).
    - Strictly limits payload byte size, report count per request, and per-token/per-IP rate.
    - Never crashes or returns 500 on malformed browser payloads.
    - Offloads alert webhook delivery out of the synchronous HTTP response path.
    """
    for header_k, header_v in _COLLECTOR_CORS_HEADERS.items():
        response.headers[header_k] = header_v

    store = await resolve_store_by_ingest_token(session, ingest_token)
    if store is None or not store.csp_ingest_token_hash:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Collector endpoint not found.",
        )

    client_ip = extract_client_ip(request, settings=settings)
    await rate_limiter.check(token_hash=store.csp_ingest_token_hash, client_ip=client_ip)

    raw_body = await _read_bounded_body(request, settings.csp_max_payload_bytes)
    ingest_res = await ingest_csp_reports(
        session,
        store=store,
        raw_body=raw_body,
        max_reports=settings.csp_max_reports_per_request,
    )

    candidate_specs = [
        {
            "group_id": str(c.group.id),
            "reason": c.reason,
            "is_new_group": c.is_new_group,
            "is_regression": c.is_regression,
        }
        for c in ingest_res.alert_candidates
    ]
    store_id = store.id
    await session.commit()

    if candidate_specs:
        dispatched_to_worker = False
        if settings.taskiq_enabled:
            try:
                await dispatch_csp_alerts_task.kiq(str(store_id), candidate_specs)
                dispatched_to_worker = True
            except Exception as exc:  # noqa: BLE001 — fallback to BackgroundTasks if Redis unavailable
                logger.warning(
                    "csp_alert_taskiq_enqueue_failed_falling_back_to_background",
                    store_id=str(store_id),
                    error=str(exc),
                )
        if not dispatched_to_worker:
            session_factory: async_sessionmaker[AsyncSession] = getattr(
                request.app.state, "db_session_factory", None
            ) or get_db_manager(settings).session_factory
            background_tasks.add_task(
                dispatch_csp_alerts_background,
                store_id=store_id,
                candidate_specs=candidate_specs,
                session_factory=session_factory,
                alert_service=alert_service,
            )

    return CspCollectorIngestResponse(
        accepted=ingest_res.accepted,
        malformed=ingest_res.malformed,
        ignored=ingest_res.ignored,
        truncated=ingest_res.truncated,
        new_groups=ingest_res.new_groups,
    )


@router.post("/api/v1/integrations/github/webhook")
async def github_pr_webhook(
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
    x_github_event: Annotated[str | None, Header(alias="X-GitHub-Event")] = None,
    x_hub_signature_256: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
) -> JSONResponse:
    """Receive HMAC-signed GitHub `pull_request` webhooks to run concrete CSP diff checks."""
    raw_body = await _read_bounded_body(request, 262_144)
    if (x_github_event or "").strip().lower() == "ping":
        return JSONResponse(status_code=200, content={"handled": True, "event": "ping"})
    if (x_github_event or "").strip().lower() != "pull_request":
        return JSONResponse(
            status_code=200,
            content={"handled": False, "reason": f"ignored_event:{x_github_event or 'unknown'}"},
        )

    try:
        payload: Any = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload.",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="GitHub webhook payload must be a JSON object.",
        )

    code, content = await handle_github_pull_request_webhook(
        session,
        raw_body=raw_body,
        payload=payload,
        signature_header=x_hub_signature_256,
        settings=settings,
        ssrf_guard=ssrf_guard,
    )
    return JSONResponse(status_code=code, content=content)
