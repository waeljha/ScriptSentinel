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

from app.api.crypto import decrypt_optional_webhook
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


def build_welcome_email_html(
    *,
    tenant_name: str,
    plan_name: str,
    max_stores: int,
    monthly_runs: int | None,
    check_interval_minutes: int,
    dashboard_url: str,
) -> tuple[str, str, str]:
    """Build (subject, html_body, text_body) for a new paid subscriber welcome email."""
    cadence_label = (
        f"toutes les {check_interval_minutes // 60} heures"
        if check_interval_minutes >= 60 and check_interval_minutes % 60 == 0
        else f"toutes les {check_interval_minutes} minutes"
    )
    runs_label = f"{monthly_runs:,} runs/mois".replace(",", " ") if monthly_runs else "surveillance continue"
    subject = f"Bienvenue sur ScriptSentinel — Offre {plan_name} activée"

    html_body = f"""<!DOCTYPE html>
<html lang="fr">
<body style="margin:0;padding:24px;background:#090b12;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:620px;margin:0 auto;background:#111524;border:1px solid #232a45;border-radius:14px;overflow:hidden;">
    <div style="background:linear-gradient(135deg,#312e81,#1d4ed8);color:#ffffff;padding:22px 24px;">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:0.08em;opacity:0.9;">ScriptSentinel</div>
      <h1 style="margin:6px 0 0;font-size:22px;">Bienvenue, {html.escape(tenant_name)}</h1>
    </div>
    <div style="padding:24px;">
      <p style="margin:0 0 14px;color:#e2e8f0;font-size:15px;line-height:1.6;">
        Votre abonnement <strong>{html.escape(plan_name)}</strong> est actif. Votre surveillance synthétique Shopify zero-footprint est prête.
      </p>
      <ul style="margin:0 0 20px;padding-left:20px;color:#cbd5e1;font-size:14px;line-height:1.7;">
        <li><strong>Quota boutiques :</strong> jusqu&apos;à {max_stores} boutique(s) Shopify</li>
        <li><strong>Volume inclus :</strong> {html.escape(runs_label)}</li>
        <li><strong>Cadence minimale :</strong> {html.escape(cadence_label)}</li>
      </ul>
      <a href="{html.escape(dashboard_url)}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:999px;font-weight:600;font-size:14px;">
        Ouvrir mon Dashboard Client
      </a>
    </div>
  </div>
</body>
</html>"""

    text_body = (
        f"Bienvenue sur ScriptSentinel, {tenant_name} !\n\n"
        f"Votre abonnement {plan_name} est désormais actif :\n"
        f"- Quota boutiques : jusqu'à {max_stores} boutique(s)\n"
        f"- Volume inclus : {runs_label}\n"
        f"- Cadence minimale : {cadence_label}\n\n"
        f"Accédez à votre Dashboard Client : {dashboard_url}\n"
    )
    return subject, html_body, text_body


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
            try:
                return decrypt_optional_webhook(
                    store.slack_webhook_url, secret_key=self._settings.secret_key
                )
            except ValueError:
                logger.warning("store_slack_webhook_decrypt_failed", store_id=str(store.id))
                return None
        if tenant and tenant.slack_webhook_url:
            try:
                return decrypt_optional_webhook(
                    tenant.slack_webhook_url, secret_key=self._settings.secret_key
                )
            except ValueError:
                logger.warning("tenant_slack_webhook_decrypt_failed", tenant_id=str(tenant.id))
                return None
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

        # 2. Slack channel (strictly SSRF-guarded incoming webhook, redirects disabled, IP-pinned)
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
                if self._http_transport is not None:
                    async with httpx.AsyncClient(
                        timeout=10.0,
                        follow_redirects=False,
                        transport=self._http_transport,
                    ) as client:
                        resp = await self._ssrf_guard.safe_post(
                            validated_webhook.normalized_url,
                            json_body=payload,
                            client=client,
                            headers={"Content-Type": "application/json"},
                            timeout=10.0,
                        )
                else:
                    resp = await self._ssrf_guard.safe_post(
                        validated_webhook.normalized_url,
                        json_body=payload,
                        headers={"Content-Type": "application/json"},
                        timeout=10.0,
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

    async def send_welcome_email(
        self,
        *,
        tenant: Tenant,
        plan_name: str,
        max_stores: int,
        monthly_runs: int | None,
        check_interval_minutes: int,
    ) -> tuple[bool, str | None]:
        """Send an onboarding welcome email via Resend after paid subscription activation."""
        recipient = (tenant.email or tenant.alert_email or "").strip()
        if not recipient or not self._settings.resend_api_key:
            return False, None

        dashboard_url = f"{self._settings.frontend_url.rstrip('/')}/dashboard"
        subject, html_body, text_body = build_welcome_email_html(
            tenant_name=tenant.name,
            plan_name=plan_name,
            max_stores=max_stores,
            monthly_runs=monthly_runs,
            check_interval_minutes=check_interval_minutes,
            dashboard_url=dashboard_url,
        )
        try:
            resend.api_key = self._settings.resend_api_key
            email_id = await self._email_sender(
                {
                    "from": self._settings.alert_from_email,
                    "to": [recipient],
                    "subject": subject,
                    "html": html_body,
                    "text": text_body,
                }
            )
            logger.info(
                "welcome_email_sent",
                tenant_id=str(tenant.id),
                recipient=recipient,
                email_id=email_id,
            )
            return True, email_id
        except Exception as exc:  # noqa: BLE001 — email errors must never break Stripe webhook
            logger.warning(
                "welcome_email_failed",
                tenant_id=str(tenant.id),
                recipient=recipient,
                error=str(exc),
            )
            return False, None

    async def send_magic_link_email(
        self,
        *,
        email: str,
        user_name: str,
        magic_link_url: str,
        ttl_minutes: int = 15,
    ) -> tuple[bool, str | None]:
        """Send a single-use passwordless sign-in / recovery email via Resend (or log in dev)."""
        recipient = email.strip().lower()
        if not recipient:
            return False, None
        if not self._settings.resend_api_key:
            if self._settings.environment.strip().lower() != "production":
                logger.info(
                    "magic_link_dev_url",
                    recipient=recipient,
                    magic_link_url=magic_link_url,
                    ttl_minutes=ttl_minutes,
                )
            else:
                logger.warning("magic_link_email_skipped_no_resend_key", recipient=recipient)
            return False, None

        safe_name = html.escape(user_name or "Bonjour")
        safe_url = html.escape(magic_link_url)
        subject = "Votre lien de connexion ScriptSentinel (valable 15 min)"
        html_body = f"""<!DOCTYPE html>
<html lang="fr">
<body style="margin:0;padding:24px;background:#0b1111;color:#eef5f1;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#111c1b;border:1px solid #264139;border-radius:14px;padding:28px;">
    <div style="font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#83f0bd;">ScriptSentinel</div>
    <h1 style="margin:8px 0 12px;font-size:20px;color:#eef5f1;">Connexion à votre espace</h1>
    <p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:#b8c7c0;">
      Bonjour {safe_name}, cliquez sur le bouton ci-dessous pour vous connecter ou réinitialiser votre accès.
      Ce lien à usage unique expire dans <strong>{ttl_minutes} minutes</strong>.
    </p>
    <a href="{safe_url}" style="display:inline-block;background:#55d9a1;color:#082218;text-decoration:none;padding:12px 22px;border-radius:10px;font-weight:700;font-size:14px;">
      Me connecter à ScriptSentinel
    </a>
    <p style="margin:20px 0 0;font-size:12px;color:#8ea198;">
      Si vous n'êtes pas à l'origine de cette demande, ignorez simplement cet email.
    </p>
  </div>
</body>
</html>"""
        text_body = (
            f"Bonjour {user_name},\n\n"
            f"Utilisez ce lien unique (valable {ttl_minutes} minutes) pour accéder à votre espace ScriptSentinel :\n"
            f"{magic_link_url}\n\n"
            "Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.\n"
        )
        try:
            resend.api_key = self._settings.resend_api_key
            email_id = await self._email_sender(
                {
                    "from": self._settings.alert_from_email,
                    "to": [recipient],
                    "subject": subject,
                    "html": html_body,
                    "text": text_body,
                }
            )
            logger.info("magic_link_email_sent", recipient=recipient, email_id=email_id)
            return True, email_id
        except Exception as exc:  # noqa: BLE001 — avoid leaking delivery details to caller
            logger.warning("magic_link_email_failed", recipient=recipient, error=str(exc))
            return False, None
