"""Team alerting dispatcher for CSP violations (Slack, Microsoft Teams, Generic HMAC Webhook).

Anti-noise & security invariants:
- Bundles multiple violation groups from a request into ONE consolidated message per destination.
- Enforces per-destination `min_occurrences` and `cooldown_minutes` silence windows.
- Always includes a clear human-readable `reason` explaining why the notification was sent.
- Decrypts target URLs and signing secrets only at dispatch time; validates URLs via `SSRFGuard`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.crypto import decrypt_secret
from app.config import Settings, get_settings
from app.db.csp_models import AlertChannelType, AlertDestination, CspViolationGroup
from app.db.models import Store
from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard
from app.services.csp_collector import AlertTriggerCandidate

logger = structlog.get_logger(__name__)


@dataclass(slots=True)
class DestinationDispatchStatus:
    """Outcome of attempting to deliver an alert to one destination."""

    destination_id: str
    channel: str
    name: str
    status: str  # sent | suppressed | failed
    reason: str
    error: str | None = None
    http_status: int | None = None


@dataclass(slots=True)
class TeamAlertBatchResult:
    """Aggregate dispatch report across all configured destinations of a project."""

    sent_count: int = 0
    suppressed_count: int = 0
    failed_count: int = 0
    results: list[DestinationDispatchStatus] = field(default_factory=list)


def _csp_dashboard_url(settings: Settings, store: Store) -> str:
    return f"{settings.frontend_url.rstrip('/')}/csp?store={store.id}"


def build_slack_csp_payload(
    *,
    store: Store,
    candidates: list[AlertTriggerCandidate],
    dashboard_url: str,
    summary_reason: str,
) -> dict[str, Any]:
    """Build a consolidated Slack Block Kit payload for CSP violation groups."""
    lines = [
        (
            f"• `{c.group.effective_directive}` — `{c.group.blocked_resource[:100]}` "
            f"(*{c.group.occurrences_count}×*, _{c.group.disposition}_) — {c.reason}"
        )
        for c in candidates[:8]
    ]
    if len(candidates) > 8:
        lines.append(f"• _… et {len(candidates) - 8} autre(s) groupe(s) regroupé(s)._")

    return {
        "text": (
            f"[CSP] {store.name} ({store.domain}) — "
            f"{len(candidates)} groupe(s) — {summary_reason}"
        ),
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🛡️ Alerte CSP — {store.name}"[:150],
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Projet :* `{store.domain}`\n"
                        f"*Pourquoi cette alerte :* {summary_reason}\n"
                        f"*Groupes concernés ({len(candidates)}) :*\n" + "\n".join(lines)
                    ),
                },
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": "Trier les violations CSP",
                            "emoji": True,
                        },
                        "url": dashboard_url,
                    }
                ],
            },
        ],
    }


def build_teams_csp_payload(
    *,
    store: Store,
    candidates: list[AlertTriggerCandidate],
    dashboard_url: str,
    summary_reason: str,
) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card webhook payload."""
    facts = [
        {"title": "Projet", "value": f"{store.name} ({store.domain})"},
        {"title": "Motif d'envoi", "value": summary_reason},
        {"title": "Groupes inclus", "value": str(len(candidates))},
    ]
    for c in candidates[:6]:
        facts.append(
            {
                "title": f"{c.group.effective_directive} ({c.group.disposition})",
                "value": f"{c.group.blocked_resource[:110]} — {c.group.occurrences_count}× ({c.reason})",
            }
        )

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": f"Alerte CSP ScriptSentinel — {store.name}",
                        },
                        {
                            "type": "FactSet",
                            "facts": facts,
                        },
                    ],
                    "actions": [
                        {
                            "type": "Action.OpenUrl",
                            "title": "Ouvrir le triage CSP",
                            "url": dashboard_url,
                        }
                    ],
                },
            }
        ],
    }


def build_generic_webhook_payload(
    *,
    store: Store,
    candidates: list[AlertTriggerCandidate],
    dashboard_url: str,
    summary_reason: str,
    event_type: str = "csp.violation.alert",
    now: datetime,
) -> dict[str, Any]:
    """Build a clean, versioned JSON payload for generic team webhooks."""
    return {
        "event": event_type,
        "schema_version": "1.0",
        "sent_at": now.isoformat(),
        "reason": summary_reason,
        "project": {
            "id": str(store.id),
            "name": store.name,
            "domain": store.domain,
            "dashboard_url": dashboard_url,
        },
        "groups": [
            {
                "id": str(c.group.id),
                "fingerprint": c.group.fingerprint,
                "grouping_key": c.group.grouping_key,
                "effective_directive": c.group.effective_directive,
                "blocked_resource": c.group.blocked_resource,
                "disposition": c.group.disposition,
                "status": c.group.status,
                "occurrences_count": c.group.occurrences_count,
                "first_seen_at": c.group.first_seen_at.isoformat(),
                "last_seen_at": c.group.last_seen_at.isoformat(),
                "alert_reason": c.reason,
            }
            for c in candidates
        ],
    }


def sign_webhook_body(body_bytes: bytes, *, signing_secret: str) -> str:
    """Compute `sha256=<hex>` HMAC signature over exact serialized webhook JSON bytes."""
    digest = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class TeamAlertService:
    """Dispatches anti-noise CSP alerts to per-project Slack, Teams, and Generic Webhooks."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        ssrf_guard: SSRFGuard | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._ssrf_guard = ssrf_guard or SSRFGuard(
            dns_timeout_seconds=self._settings.ssrf_dns_timeout_seconds
        )
        self._http_transport = http_transport

    async def _post_json(
        self,
        *,
        target_url: str,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[bool, int | None, str | None]:
        validated = await self._ssrf_guard.validate_url(target_url)
        body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", **(extra_headers or {})}

        if self._http_transport is not None:
            async with httpx.AsyncClient(
                timeout=10.0,
                follow_redirects=False,
                transport=self._http_transport,
            ) as client:
                resp = await self._ssrf_guard.safe_post(
                    validated.normalized_url,
                    content=body_bytes,
                    client=client,
                    headers=headers,
                    timeout=10.0,
                )
        else:
            resp = await self._ssrf_guard.safe_post(
                validated.normalized_url,
                content=body_bytes,
                headers=headers,
                timeout=10.0,
            )
        if 200 <= resp.status_code < 300:
            return True, resp.status_code, None
        return False, resp.status_code, f"HTTP {resp.status_code}"

    async def _deliver_to_destination(
        self,
        *,
        dest: AlertDestination,
        store: Store,
        candidates: list[AlertTriggerCandidate],
        summary_reason: str,
        event_type: str,
        now: datetime,
    ) -> DestinationDispatchStatus:
        dashboard_url = _csp_dashboard_url(self._settings, store)
        try:
            target_url = decrypt_secret(
                dest.target_url_encrypted, secret_key=self._settings.secret_key
            )
        except ValueError as exc:
            dest.last_status = "failed"
            dest.last_error = f"secret_decrypt_error: {exc}"
            return DestinationDispatchStatus(
                destination_id=str(dest.id),
                channel=dest.channel,
                name=dest.name,
                status="failed",
                reason=summary_reason,
                error=dest.last_error,
            )

        extra_headers: dict[str, str] = {
            "X-ScriptSentinel-Event": event_type,
            "X-ScriptSentinel-Timestamp": str(int(now.timestamp())),
        }

        if dest.channel == AlertChannelType.SLACK.value:
            payload = build_slack_csp_payload(
                store=store,
                candidates=candidates,
                dashboard_url=dashboard_url,
                summary_reason=summary_reason,
            )
        elif dest.channel == AlertChannelType.TEAMS.value:
            payload = build_teams_csp_payload(
                store=store,
                candidates=candidates,
                dashboard_url=dashboard_url,
                summary_reason=summary_reason,
            )
        else:
            payload = build_generic_webhook_payload(
                store=store,
                candidates=candidates,
                dashboard_url=dashboard_url,
                summary_reason=summary_reason,
                event_type=event_type,
                now=now,
            )
            if dest.signing_secret_encrypted:
                signing_secret = decrypt_secret(
                    dest.signing_secret_encrypted, secret_key=self._settings.secret_key
                )
                serialized = json.dumps(
                    payload, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                extra_headers["X-ScriptSentinel-Signature"] = sign_webhook_body(
                    serialized, signing_secret=signing_secret
                )

        try:
            ok, status_code, err = await self._post_json(
                target_url=target_url,
                payload=payload,
                extra_headers=extra_headers,
            )
        except SSRFBlockedError as exc:
            ok, status_code, err = False, None, f"ssrf_blocked: {exc.reason}"
        except Exception as exc:  # noqa: BLE001 — delivery error must not crash collector
            ok, status_code, err = False, None, f"dispatch_error: {exc}"

        dest.last_reason = summary_reason[:255]
        if ok:
            dest.last_sent_at = now
            dest.last_status = "sent"
            dest.last_error = None
            return DestinationDispatchStatus(
                destination_id=str(dest.id),
                channel=dest.channel,
                name=dest.name,
                status="sent",
                reason=summary_reason,
                http_status=status_code,
            )

        dest.last_status = "failed"
        dest.last_error = (err or "delivery_failed")[:500]
        logger.warning(
            "csp_team_alert_failed",
            store_id=str(store.id),
            destination_id=str(dest.id),
            channel=dest.channel,
            error=dest.last_error,
        )
        return DestinationDispatchStatus(
            destination_id=str(dest.id),
            channel=dest.channel,
            name=dest.name,
            status="failed",
            reason=summary_reason,
            error=dest.last_error,
            http_status=status_code,
        )

    async def dispatch_csp_alerts(
        self,
        session: AsyncSession,
        *,
        store: Store,
        candidates: list[AlertTriggerCandidate],
        now: datetime | None = None,
    ) -> TeamAlertBatchResult:
        """Send consolidated alerts for eligible CSP violation groups to enabled destinations."""
        batch = TeamAlertBatchResult()
        if not candidates:
            return batch

        ts = now or datetime.now(UTC)
        destinations = (
            (
                await session.execute(
                    select(AlertDestination).where(
                        AlertDestination.store_id == store.id,
                        AlertDestination.is_enabled.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
        if not destinations:
            return batch

        alerted_groups: set[Any] = set()
        for dest in destinations:
            if dest.last_sent_at is not None and dest.cooldown_minutes > 0:
                last_sent = (
                    dest.last_sent_at
                    if dest.last_sent_at.tzinfo is not None
                    else dest.last_sent_at.replace(tzinfo=UTC)
                )
                if ts - last_sent < timedelta(minutes=dest.cooldown_minutes):
                    has_regression = any(c.is_regression for c in candidates)
                    if not has_regression:
                        reason = f"Fenêtre de silence active ({dest.cooldown_minutes} min)"
                        dest.last_status = "suppressed"
                        dest.last_reason = reason
                        batch.suppressed_count += 1
                        batch.results.append(
                            DestinationDispatchStatus(
                                destination_id=str(dest.id),
                                channel=dest.channel,
                                name=dest.name,
                                status="suppressed",
                                reason=reason,
                            )
                        )
                        continue

            eligible = [
                c
                for c in candidates
                if c.is_regression or c.group.occurrences_count >= max(1, dest.min_occurrences)
            ]
            if not eligible:
                reason = f"Seuil minimal non atteint ({dest.min_occurrences} occurrence(s))"
                dest.last_status = "suppressed"
                dest.last_reason = reason
                batch.suppressed_count += 1
                batch.results.append(
                    DestinationDispatchStatus(
                        destination_id=str(dest.id),
                        channel=dest.channel,
                        name=dest.name,
                        status="suppressed",
                        reason=reason,
                    )
                )
                continue

            unique_reasons = list(dict.fromkeys(c.reason for c in eligible))
            summary_reason = (
                unique_reasons[0]
                if len(unique_reasons) == 1
                else f"{len(eligible)} groupes alertés ({unique_reasons[0]})"
            )
            delivery = await self._deliver_to_destination(
                dest=dest,
                store=store,
                candidates=eligible,
                summary_reason=summary_reason,
                event_type="csp.violation.alert",
                now=ts,
            )
            batch.results.append(delivery)
            if delivery.status == "sent":
                batch.sent_count += 1
                for c in eligible:
                    c.group.last_alerted_at = ts
                    c.group.last_alerted_count = c.group.occurrences_count
                    c.group.last_alert_reason = c.reason[:255]
                    alerted_groups.add(c.group.id)
            else:
                batch.failed_count += 1

        return batch

    async def send_test_alert(
        self,
        *,
        dest: AlertDestination,
        store: Store,
        now: datetime | None = None,
    ) -> DestinationDispatchStatus:
        """Send an explicit test notification to verify webhook connectivity and signing."""
        ts = now or datetime.now(UTC)
        from app.db.csp_models import CspViolationGroup

        synthetic_group = CspViolationGroup(
            store_id=store.id,
            tenant_id=store.tenant_id,
            fingerprint="0" * 64,
            grouping_key=f"script-src | https://cdn.example.test/widget.js | report | {store.domain}",
            effective_directive="script-src",
            violated_directive="script-src",
            blocked_resource="https://cdn.example.test/widget.js",
            disposition="report",
            status="new",
            occurrences_count=1,
            first_seen_at=ts,
            last_seen_at=ts,
        )
        candidate = AlertTriggerCandidate(
            group=synthetic_group,
            reason="Test manuel déclenché depuis ScriptSentinel",
            is_new_group=True,
            is_regression=False,
        )
        return await self._deliver_to_destination(
            dest=dest,
            store=store,
            candidates=[candidate],
            summary_reason="Test de connexion manuel depuis ScriptSentinel",
            event_type="csp.alert.test",
            now=ts,
        )


async def dispatch_csp_alerts_background(
    *,
    store_id: uuid.UUID,
    candidate_specs: list[dict[str, Any]],
    session_factory: async_sessionmaker[AsyncSession],
    alert_service: TeamAlertService,
) -> TeamAlertBatchResult:
    """Dispatch CSP violation alerts outside the synchronous HTTP collector path."""
    if not candidate_specs:
        return TeamAlertBatchResult()
    try:
        group_ids: list[uuid.UUID] = []
        spec_by_id: dict[uuid.UUID, dict[str, Any]] = {}
        for spec in candidate_specs:
            gid = uuid.UUID(str(spec["group_id"]))
            group_ids.append(gid)
            spec_by_id[gid] = spec

        async with session_factory() as session:
            store = (
                await session.execute(select(Store).where(Store.id == store_id))
            ).scalar_one_or_none()
            if store is None:
                return TeamAlertBatchResult()

            groups = (
                (
                    await session.execute(
                        select(CspViolationGroup).where(
                            CspViolationGroup.store_id == store.id,
                            CspViolationGroup.id.in_(group_ids),
                        )
                    )
                )
                .scalars()
                .all()
            )
            candidates: list[AlertTriggerCandidate] = []
            for grp in groups:
                grp_spec = spec_by_id.get(grp.id)
                if grp_spec is None:
                    continue
                candidates.append(
                    AlertTriggerCandidate(
                        group=grp,
                        reason=str(grp_spec.get("reason") or "Violation CSP détectée"),
                        is_new_group=bool(grp_spec.get("is_new_group", False)),
                        is_regression=bool(grp_spec.get("is_regression", False)),
                    )
                )
            if not candidates:
                return TeamAlertBatchResult()

            result = await alert_service.dispatch_csp_alerts(
                session,
                store=store,
                candidates=candidates,
            )
            await session.commit()
            return result
    except Exception as exc:  # noqa: BLE001 — background alerting failure must never crash worker
        logger.warning(
            "csp_alert_background_dispatch_error",
            store_id=str(store_id),
            error=str(exc),
        )
        return TeamAlertBatchResult()
