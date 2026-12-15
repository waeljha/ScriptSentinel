"""Unit & integration tests for Resend Email and anti-SSRF Slack Block Kit notifications."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from app.config import Settings
from app.db.models import AuditRun, Incident, IncidentStatus, RunTrigger, Store, Tenant
from app.scanner.models import IncidentSeverity, IncidentType, ScanStatus
from app.scanner.ssrf_guard import SSRFGuard
from app.services.notifications import NotificationService


async def _mock_dns_resolver(hostname: str, port: int) -> list[str]:
    if hostname == "internal-slack.local.corp":
        return ["10.0.0.42"]
    return ["34.226.14.55"]


def _make_entities(
    *,
    run_status: str = ScanStatus.INCIDENT_DETECTED.value,
    slack_url: str | None = "https://hooks.slack.com/services/T000/B000/XXXX",
) -> tuple[Tenant, Store, AuditRun, Incident]:
    now = datetime.now(UTC)
    tenant = Tenant(
        id=uuid.uuid4(),
        name="Atelier Paris",
        email="founder@atelier-paris.fr",
        api_key_hash="a" * 64,
        api_key_prefix="ss_live_12345678",
        plan="professional",
        max_stores=5,
        check_interval_minutes=60,
        alert_email="secops@atelier-paris.fr",
        slack_webhook_url=slack_url,
    )
    store = Store(
        id=uuid.uuid4(),
        tenant_id=tenant.id,
        name="Atelier Paris Store",
        url="https://atelier-paris.fr/",
        domain="atelier-paris.fr",
        check_interval_minutes=60,
    )
    run = AuditRun(
        id=uuid.uuid4(),
        store_id=store.id,
        tenant_id=tenant.id,
        public_token="tok_alert_proof_123",
        trigger=RunTrigger.SCHEDULED.value,
        store_url=store.url,
        store_domain=store.domain,
        status=run_status,
        ai_diagnosis={
            "executive_summary": "CRITICAL Checkout Hijacking to evil-pay.top.",
            "root_cause": "Injected redirect listener on checkout button.",
            "remediation_steps": ["Revert theme.liquid", "Revoke suspect app tokens"],
        },
        report_payload={},
        started_at=now,
        finished_at=now,
        created_at=now,
    )
    incident = Incident(
        id=uuid.uuid4(),
        run_id=run.id,
        store_id=store.id,
        tenant_id=tenant.id,
        incident_type=IncidentType.CHECKOUT_HIJACKING.value,
        severity=IncidentSeverity.CRITICAL.value,
        status=IncidentStatus.OPEN.value,
        viewport="mobile",
        title="Checkout Hijacking detected on mobile",
        description="Checkout button redirected to evil-pay.top.",
        evidence={"hostname": "evil-pay.top"},
        ai_remediation_steps=["Revert theme.liquid"],
        created_at=now,
        updated_at=now,
    )
    return tenant, store, run, incident


async def test_healthy_and_isolated_runs_never_send_alerts() -> None:
    sent_emails: list[dict[str, Any]] = []
    slack_requests: list[httpx.Request] = []

    async def _fake_email(params: dict[str, Any]) -> str:
        sent_emails.append(params)
        return "re_123"

    def _slack_handler(req: httpx.Request) -> httpx.Response:
        slack_requests.append(req)
        return httpx.Response(200, text="ok")

    service = NotificationService(
        settings=Settings(
            resend_api_key="re_test_key",
            frontend_url="https://app.scriptsentinel.io",
        ),
        ssrf_guard=SSRFGuard(dns_resolver=_mock_dns_resolver),
        email_sender=_fake_email,
        http_transport=httpx.MockTransport(_slack_handler),
    )

    for non_alert_status in (
        ScanStatus.HEALTHY.value,
        ScanStatus.PASSWORD_PROTECTED.value,
        ScanStatus.BOT_CHALLENGE.value,
    ):
        tenant, store, run, incident = _make_entities(run_status=non_alert_status)
        res = await service.notify_run_incidents(
            run=run,
            incidents=[incident],
            store=store,
            tenant=tenant,
        )
        assert res.triggered is False
        assert res.email_sent is False
        assert res.slack_sent is False

    assert sent_emails == []
    assert slack_requests == []


async def test_confirmed_incident_dispatches_resend_email_and_slack_once_idempotently() -> None:
    sent_emails: list[dict[str, Any]] = []
    slack_payloads: list[dict[str, Any]] = []

    async def _fake_email(params: dict[str, Any]) -> str:
        sent_emails.append(params)
        return "re_email_999"

    def _slack_handler(req: httpx.Request) -> httpx.Response:
        slack_payloads.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    service = NotificationService(
        settings=Settings(
            resend_api_key="re_live_key",
            alert_from_email="alerts@scriptsentinel.io",
            frontend_url="https://app.scriptsentinel.io",
        ),
        ssrf_guard=SSRFGuard(dns_resolver=_mock_dns_resolver),
        email_sender=_fake_email,
        http_transport=httpx.MockTransport(_slack_handler),
    )

    tenant, store, run, incident = _make_entities()
    res = await service.notify_run_incidents(
        run=run,
        incidents=[incident],
        store=store,
        tenant=tenant,
    )

    assert res.triggered is True
    assert res.email_sent is True
    assert res.email_id == "re_email_999"
    assert res.email_recipient == "secops@atelier-paris.fr"
    assert res.slack_sent is True
    assert res.slack_webhook_host == "hooks.slack.com"
    assert res.incidents_notified == 1
    assert incident.alert_sent_at is not None

    # Validate Email content
    assert len(sent_emails) == 1
    assert "[CRITICAL]" in sent_emails[0]["subject"]
    assert "https://app.scriptsentinel.io/audit/tok_alert_proof_123" in sent_emails[0]["html"]
    assert "evil-pay.top" in sent_emails[0]["text"]

    # Validate Slack Block Kit payload
    assert len(slack_payloads) == 1
    assert slack_payloads[0]["blocks"][0]["type"] == "header"
    assert (
        slack_payloads[0]["blocks"][-1]["elements"][0]["url"]
        == "https://app.scriptsentinel.io/audit/tok_alert_proof_123"
    )

    # Second invocation is a no-op because `incident.alert_sent_at` is already stamped
    second = await service.notify_run_incidents(
        run=run,
        incidents=[incident],
        store=store,
        tenant=tenant,
    )
    assert second.triggered is False
    assert len(sent_emails) == 1
    assert len(slack_payloads) == 1


async def test_slack_webhook_enforces_strict_ssrf_guard_without_blocking_email() -> None:
    sent_emails: list[dict[str, Any]] = []
    slack_requests: list[httpx.Request] = []

    async def _fake_email(params: dict[str, Any]) -> str:
        sent_emails.append(params)
        return "re_safe_email"

    def _slack_handler(req: httpx.Request) -> httpx.Response:
        slack_requests.append(req)
        return httpx.Response(200, text="ok")

    service = NotificationService(
        settings=Settings(resend_api_key="re_live_key"),
        ssrf_guard=SSRFGuard(dns_resolver=_mock_dns_resolver),
        email_sender=_fake_email,
        http_transport=httpx.MockTransport(_slack_handler),
    )

    for unsafe_webhook in (
        "http://hooks.slack.com/services/T0/B0/INSECURE",
        "https://169.254.169.254/latest/meta-data/",
        "https://internal-slack.local.corp/webhook",
    ):
        tenant, store, run, incident = _make_entities(slack_url=unsafe_webhook)
        res = await service.notify_run_incidents(
            run=run,
            incidents=[incident],
            store=store,
            tenant=tenant,
        )
        assert res.email_sent is True
        assert res.slack_sent is False
        assert any("slack_webhook_ssrf_blocked" in err for err in res.errors)

    # Zero HTTP requests were ever dispatched to blocked Slack webhook targets
    assert slack_requests == []
    assert len(sent_emails) == 3
