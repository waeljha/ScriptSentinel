"""Event-driven incident alerting via Email (Resend) and Slack Block Kit webhooks.

Security & Cost Invariants:
- Triggered ONLY on confirmed incidents (never on healthy, /password, or bot_challenge runs).
- Sends a single consolidated digest per run and stamps `Incident.alert_sent_at` for idempotency.
- Validates every outbound Slack webhook URL through `SSRFGuard` with `follow_redirects=False`.
"""

from __future__ import annotations

import html
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import resend
import structlog
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.db.models import AuditRun, Incident, Store, Tenant
from app.scanner.models import IncidentSeverity, ScanStatus
from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard

logger = structlog.get_logger(__name__)

EmailSenderFn = Callable[[dict[str, Any]], Awaitable[str | None]]

SEVERITY_COLORS: dict[str, str] = {
    IncidentSeverity.CRITICAL.value: "#dc2626",
    IncidentSeverity.HIGH.value: "#ea580c",
    IncidentSeverity.MEDIUM.value: "#d97706",
    IncidentSeverity.LOW.value: "#475569",
}

SEVERITY_ORDER: dict[str, int] = {
    IncidentSeverity.CRITICAL.value: 4,
    IncidentSeverity.HIGH.value: 3,
    IncidentSeverity.MEDIUM.value: 2,
    IncidentSeverity.LOW.value: 1,
}


class NotificationDispatchResult(BaseModel):
    """Telemetry returned after dispatching incident alerts for a run."""

    triggered: bool = False
    email_sent: bool = False
    email_id: str | None = None
    email_recipient: str | None = None
    slack_sent: bool = False
    slack_webhook_host: str | None = None
    incidents_notified: int = 0
    errors: list[str] = Field(default_factory=list)


def _highest_severity(incidents: list[Incident]) -> str:
    if not incidents:
        return IncidentSeverity.MEDIUM.value
    return max(
        (inc.severity for inc in incidents),
        key=lambda sev: SEVERITY_ORDER.get(sev, 0),
    )


def _build_report_url(settings: Settings, run: AuditRun) -> str:
    return f"{settings.frontend_url.rstrip('/')}/audit/{run.public_token}"


def build_alert_email_html(
    *,
    run: AuditRun,
    incidents: list[Incident],
    report_url: str,
    store_name: str | None = None,
) -> tuple[str, str, str]:
    """Build (subject, html_body, text_body) for a confirmed incident alert."""
    top_severity = _highest_severity(incidents).upper()
    banner_color = SEVERITY_COLORS.get(top_severity.lower(), "#dc2626")
    display_store = store_name or run.store_domain

    subject = (
        f"[{top_severity}] ScriptSentinel Alert — {display_store} "
        f"({len(incidents)} anomalie{'s' if len(incidents) > 1 else ''})"
    )

    ai_diag = run.ai_diagnosis or {}
    exec_summary = str(
        ai_diag.get("executive_summary")
        or incidents[0].ai_summary
        or incidents[0].description
    )
    root_cause = str(ai_diag.get("root_cause") or incidents[0].ai_root_cause or "")
    remediation_steps: list[str] = list(
        ai_diag.get("remediation_steps") or incidents[0].ai_remediation_steps or []
    )

    incident_rows_html: list[str] = []
    incident_lines_txt: list[str] = []
    for inc in incidents:
        vp_tag = f" ({inc.viewport})" if inc.viewport else ""
        incident_rows_html.append(
            f"<tr>"
            f"<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;font-weight:600;'>"
            f"{html.escape(inc.severity.upper())}</td>"
            f"<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;'>"
            f"<strong>{html.escape(inc.title)}{html.escape(vp_tag)}</strong><br/>"
            f"<span style='color:#475569;font-size:13px;'>{html.escape(inc.description)}</span>"
            f"</td></tr>"
        )
        incident_lines_txt.append(
            f"- [{inc.severity.upper()}]{vp_tag} {inc.title}: {inc.description}"
        )

    remediation_html = ""
    if remediation_steps:
        items = "".join(f"<li style='margin-bottom:6px;'>{html.escape(s)}</li>" for s in remediation_steps)
        remediation_html = (
            f"<h3 style='font-size:15px;color:#0f172a;margin:20px 0 8px;'>Actions recommandées</h3>"
            f"<ol style='margin:0;padding-left:20px;color:#334155;font-size:14px;'>{items}</ol>"
        )

    root_cause_html = (
        f"<p style='margin:8px 0 0;color:#334155;font-size:14px;'>"
        f"<strong>Cause probable :</strong> {html.escape(root_cause)}</p>"
        if root_cause
        else ""
    )

    html_body = f"""<!DOCTYPE html>
<html lang="fr">
<body style="margin:0;padding:24px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
    <div style="background:{banner_color};color:#ffffff;padding:16px 24px;">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:0.08em;opacity:0.9;">ScriptSentinel Synthetic Monitor</div>
      <h1 style="margin:4px 0 0;font-size:20px;">[{html.escape(top_severity)}] {html.escape(display_store)}</h1>
    </div>
    <div style="padding:24px;">
      <p style="margin:0;color:#0f172a;font-size:15px;line-height:1.5;">{html.escape(exec_summary)}</p>
      {root_cause_html}
      <h3 style="font-size:15px;color:#0f172a;margin:20px 0 8px;">Anomalies confirmées ({len(incidents)})</h3>
      <table style="width:100%;border-collapse:collapse;font-size:14px;">
        <tbody>{''.join(incident_rows_html)}</tbody>
      </table>
      {remediation_html}
      <div style="margin-top:24px;">
        <a href="{html.escape(report_url)}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:6px;font-weight:600;font-size:14px;">
          Voir la preuve vidéo WebM &amp; le rapport complet
        </a>
      </div>
    </div>
  </div>
</body>
</html>"""

    remediation_txt = (
        "\nActions recommandées :\n" + "\n".join(f"  {idx}. {s}" for idx, s in enumerate(remediation_steps, 1))
        if remediation_steps
        else ""
    )
    text_body = (
        f"[{top_severity}] Alerte ScriptSentinel — {display_store}\n"
        f"Boutique : {run.store_url}\n\n"
        f"Résumé : {exec_summary}\n"
        + (f"Cause probable : {root_cause}\n" if root_cause else "")
        + "\nAnomalies confirmées :\n"
        + "\n".join(incident_lines_txt)
        + remediation_txt
        + f"\n\nPreuve vidéo WebM & rapport complet : {report_url}\n"
    )
    return subject, html_body, text_body


def build_slack_block_kit_payload(
    *,
    run: AuditRun,
    incidents: list[Incident],
    report_url: str,
    store_name: str | None = None,
) -> dict[str, Any]:
    """Build a structured Slack Block Kit message for incoming webhooks."""
    top_severity = _highest_severity(incidents).upper()
    display_store = store_name or run.store_domain
    ai_diag = run.ai_diagnosis or {}
    exec_summary = str(
        ai_diag.get("executive_summary")
        or incidents[0].ai_summary
        or incidents[0].description
    )

    bullet_lines = [
        f"• *[{inc.severity.upper()}]* {inc.title}"
        + (f" _({inc.viewport})_" if inc.viewport else "")
        for inc in incidents[:8]
    ]
    fallback_text = (
        f"[{top_severity}] ScriptSentinel Alert on {display_store}: "
        f"{len(incidents)} confirmed incident(s) — {report_url}"
    )

    return {
        "text": fallback_text,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🚨 [{top_severity}] ScriptSentinel — {display_store}"[:150],
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Boutique :* `{run.store_domain}`\n"
                        f"*Diagnostic :* {exec_summary[:600]}"
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Anomalies confirmées :*\n" + "\n".join(bullet_lines),
                },
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": "Voir la vidéo WebM & le rapport",
                            "emoji": True,
                        },
                        "style": "danger" if top_severity in {"CRITICAL", "HIGH"} else "primary",
                        "url": report_url,
                    }
                ],
            },
        ],
    }


async def _default_resend_sender(params: dict[str, Any]) -> str | None:
    response = await resend.Emails.send_async(params)  # type: ignore[arg-type]
    if isinstance(response, dict):
        return str(response.get("id")) if response.get("id") else None
    email_id = getattr(response, "id", None)
    return str(email_id) if email_id else None


class NotificationService:
    """Dispatches Resend emails and SSRF-guarded Slack webhooks on confirmed incidents."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        ssrf_guard: SSRFGuard | None = None,
        email_sender: EmailSenderFn | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._ssrf_guard = ssrf_guard or SSRFGuard(
            dns_timeout_seconds=self._settings.ssrf_dns_timeout_seconds
        )
        self._email_sender = email_sender or _default_resend_sender
        self._http_transport = http_transport

    def _resolve_email_recipient(
        self, store: Store | None, tenant: Tenant | None
    ) -> str | None:
        if store and store.alert_email:
            return store.alert_email.strip()
        if tenant and tenant.alert_email:
            return tenant.alert_email.strip()
        if tenant and tenant.email:
            return tenant.email.strip()
        return None

    def _resolve_slack_webhook(
        self, store: Store | None, tenant: Tenant | None
    ) -> str | None:
        if store and store.slack_webhook_url:
            return store.slack_webhook_url.strip()
        if tenant and tenant.slack_webhook_url:
            return tenant.slack_webhook_url.strip()
        if self._settings.default_slack_webhook_url:
            return self._settings.default_slack_webhook_url.strip()
        return None

    async def notify_run_incidents(
        self,
        *,
        run: AuditRun,
        incidents: list[Incident],
        store: Store | None = None,
        tenant: Tenant | None = None,
    ) -> NotificationDispatchResult:
        """Send consolidated Email & Slack alerts for un-notified confirmed incidents."""
        if run.status != ScanStatus.INCIDENT_DETECTED.value or not incidents:
            return NotificationDispatchResult(triggered=False)

        pending_incidents = [inc for inc in incidents if inc.alert_sent_at is None]
        if not pending_incidents:
            return NotificationDispatchResult(triggered=False)

        result = NotificationDispatchResult(triggered=True)
        report_url = _build_report_url(self._settings, run)
        store_name = store.name if store else None

        # 1. Email channel (Resend)
        recipient = self._resolve_email_recipient(store, tenant)
        result.email_recipient = recipient
        if recipient and self._settings.resend_api_key:
            try:
                resend.api_key = self._settings.resend_api_key
                subject, html_body, text_body = build_alert_email_html(
                    run=run,
                    incidents=pending_incidents,
                    report_url=report_url,
                    store_name=store_name,
                )
                email_id = await self._email_sender(
                    {
                        "from": self._settings.alert_from_email,
                        "to": [recipient],
                        "subject": subject,
                        "html": html_body,
                        "text": text_body,
                    }
                )
                result.email_sent = True
                result.email_id = email_id
            except Exception as exc:  # noqa: BLE001 — email failure must not block Slack alert
                err_msg = f"email_dispatch_failed: {exc}"
                result.errors.append(err_msg)
                logger.warning(
                    "resend_alert_failed",
                    run_id=str(run.id),
                    recipient=recipient,
                    error=str(exc),
                )

        # 2. Slack channel (strictly SSRF-guarded incoming webhook, redirects disabled)
        slack_url = self._resolve_slack_webhook(store, tenant)
        if slack_url:
            try:
                validated_webhook = await self._ssrf_guard.validate_url(slack_url)
                result.slack_webhook_host = validated_webhook.hostname
                payload = build_slack_block_kit_payload(
                    run=run,
                    incidents=pending_incidents,
                    report_url=report_url,
                    store_name=store_name,
                )
                async with httpx.AsyncClient(
                    timeout=10.0,
                    follow_redirects=False,
                    transport=self._http_transport,
                ) as client:
                    resp = await client.post(
                        validated_webhook.normalized_url,
                        json=payload,
                        headers={"Content-Type": "application/json"},
                    )
                if 200 <= resp.status_code < 300:
                    result.slack_sent = True
                else:
                    err_msg = f"slack_webhook_http_{resp.status_code}"
                    result.errors.append(err_msg)
                    logger.warning(
                        "slack_alert_non_2xx",
                        run_id=str(run.id),
                        status_code=resp.status_code,
                    )
            except SSRFBlockedError as exc:
                err_msg = f"slack_webhook_ssrf_blocked: {exc.reason}"
                result.errors.append(err_msg)
                logger.error(
                    "slack_webhook_ssrf_blocked",
                    run_id=str(run.id),
                    url=slack_url,
                    reason=exc.reason,
                )
            except Exception as exc:  # noqa: BLE001 — alert failure must not roll back persisted run
                err_msg = f"slack_dispatch_failed: {exc}"
                result.errors.append(err_msg)
                logger.warning("slack_alert_failed", run_id=str(run.id), error=str(exc))

        if result.email_sent or result.slack_sent:
            sent_at = datetime.now(UTC)
            for inc in pending_incidents:
                inc.alert_sent_at = sent_at
            result.incidents_notified = len(pending_incidents)

        return result
