"""Unit tests for event-driven LiteLLM/Pydantic AI diagnostics and deterministic fallback."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app.config import Settings
from app.scanner.models import (
    CapturedScript,
    DetectedIncident,
    IncidentSeverity,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
)
from app.services.ai_diagnostics import (
    AIDiagnosticsService,
    should_invoke_diagnostics,
)


def _healthy_audit() -> StoreAuditResult:
    return StoreAuditResult(
        store_url="https://clean-brand.com/",
        store_domain="clean-brand.com",
        status=ScanStatus.HEALTHY,
    )


def _hijacked_audit() -> StoreAuditResult:
    deprecated = CapturedScript(
        url="https://static.klaviyo.com/onsite/js/klaviyo.js?shop=brand.myshopify.com",
        hostname="static.klaviyo.com",
        status_code=200,
        sha256="a" * 64,
        is_third_party=True,
        is_script_tag_2027=True,
        shop_param="brand.myshopify.com",
        app_name="Klaviyo",
        app_category="Email & SMS Marketing",
        migration_hint="Enable Klaviyo App Embed in Theme Editor.",
        viewport=ViewportProfile.MOBILE,
    )
    return StoreAuditResult(
        store_url="https://brand.com/",
        store_domain="brand.com",
        status=ScanStatus.INCIDENT_DETECTED,
        checkout_hijack_detected=True,
        deprecated_script_tags=[deprecated],
        scripts=[deprecated],
        incidents=[
            DetectedIncident(
                incident_type=IncidentType.CHECKOUT_HIJACKING,
                severity=IncidentSeverity.CRITICAL,
                title="Checkout Hijacking detected",
                description="Checkout redirected to evil-pay.top.",
                viewport=ViewportProfile.MOBILE,
                evidence={"hostname": "evil-pay.top", "redirect_url": "https://evil-pay.top/pay"},
            ),
            DetectedIncident(
                incident_type=IncidentType.SCRIPT_TAG_2027_DEPRECATED,
                severity=IncidentSeverity.MEDIUM,
                title="Deprecated 2027 Script Tag: Klaviyo",
                description="Loaded via ?shop=brand.myshopify.com.",
                viewport=ViewportProfile.MOBILE,
                evidence={"app_name": "Klaviyo"},
            ),
        ],
    )


async def test_healthy_password_and_bot_challenge_never_invoke_ai() -> None:
    service = AIDiagnosticsService(settings=Settings(openai_api_key="sk-test-key"))
    with patch("app.services.ai_diagnostics.litellm.acompletion", new_callable=AsyncMock) as mock_ai:
        assert await service.diagnose(_healthy_audit()) is None

        pwd = StoreAuditResult(
            store_url="https://locked.com/",
            store_domain="locked.com",
            status=ScanStatus.PASSWORD_PROTECTED,
        )
        assert should_invoke_diagnostics(pwd) is False
        assert await service.diagnose(pwd) is None

        cf = StoreAuditResult(
            store_url="https://cf.com/",
            store_domain="cf.com",
            status=ScanStatus.BOT_CHALLENGE,
        )
        assert should_invoke_diagnostics(cf) is False
        assert await service.diagnose(cf) is None

        mock_ai.assert_not_called()


async def test_deterministic_fallback_when_no_api_key_configured() -> None:
    service = AIDiagnosticsService(
        settings=Settings(openai_api_key=None, anthropic_api_key=None, gemini_api_key=None)
    )
    report = await service.diagnose(_hijacked_audit())
    assert report is not None
    assert report.used_fallback is True
    assert report.invoked_ai is False
    assert report.provider == "deterministic_fallback"
    assert report.severity_assessment == IncidentSeverity.CRITICAL
    assert "evil-pay.top" in report.executive_summary
    assert "Klaviyo" in report.affected_apps
    assert len(report.remediation_steps) >= 2
    assert any("Klaviyo" in step for step in report.script_tag_2027_action_plan)


async def test_litellm_success_returns_pydantic_validated_report() -> None:
    llm_payload = {
        "executive_summary": "Checkout hijacking redirects shoppers to evil-pay.top alongside a 2027 Klaviyo Script Tag.",
        "business_impact": "Immediate payment skimming and conversion loss on mobile checkout.",
        "root_cause": "Unauthorized checkout redirect injected into cart submission flow pointing to evil-pay.top.",
        "severity_assessment": "critical",
        "affected_apps": ["Klaviyo", "evil-pay.top"],
        "remediation_steps": [
            "Audit cart.liquid and theme.liquid for evil-pay.top immediately.",
            "Rotate collaborator credentials and revert to last clean theme.",
        ],
        "script_tag_2027_action_plan": [
            "Enable Klaviyo App Embed in Online Store > Themes > Customize."
        ],
        "confidence": 0.94,
    }
    fake_resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(llm_payload)))]
    )

    service = AIDiagnosticsService(
        settings=Settings(ai_model="openai/gpt-4o-mini", openai_api_key="sk-test-valid")
    )
    with patch(
        "app.services.ai_diagnostics.litellm.acompletion",
        new_callable=AsyncMock,
        return_value=fake_resp,
    ) as mock_ai:
        report = await service.diagnose(_hijacked_audit())

    mock_ai.assert_awaited_once()
    assert report is not None
    assert report.used_fallback is False
    assert report.invoked_ai is True
    assert report.provider == "litellm:openai/gpt-4o-mini"
    assert report.confidence == 0.94
    assert report.severity_assessment == IncidentSeverity.CRITICAL


async def test_litellm_malformed_output_falls_back_deterministically() -> None:
    bad_resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="not valid json at all"))]
    )
    service = AIDiagnosticsService(
        settings=Settings(ai_model="openai/gpt-4o-mini", openai_api_key="sk-test-valid")
    )
    with patch(
        "app.services.ai_diagnostics.litellm.acompletion",
        new_callable=AsyncMock,
        return_value=bad_resp,
    ):
        report = await service.diagnose(_hijacked_audit())

    assert report is not None
    assert report.used_fallback is True
    assert report.provider == "deterministic_fallback"
    assert "evil-pay.top" in report.executive_summary


async def test_unconfirmed_passive_warning_uses_deterministic_engine_with_zero_llm_calls() -> None:
    passive_audit = StoreAuditResult(
        store_url="https://passive-shop.com/",
        store_domain="passive-shop.com",
        status=ScanStatus.INCIDENT_DETECTED,
        consensus_confirmed=False,
        duplicate_jquery_detected=True,
        incidents=[
            DetectedIncident(
                incident_type=IncidentType.DUPLICATE_JQUERY,
                severity=IncidentSeverity.MEDIUM,
                title="Duplicate jQuery Library Loads Detected",
                description="Multiple jQuery bundles loaded.",
                viewport=ViewportProfile.MOBILE,
                evidence={"jquery_versions": ["3.6.0", "1.12.4"]},
            )
        ],
    )
    service = AIDiagnosticsService(
        settings=Settings(ai_model="openai/gpt-4o-mini", openai_api_key="sk-test-valid")
    )
    with patch(
        "app.services.ai_diagnostics.litellm.acompletion",
        new_callable=AsyncMock,
    ) as mock_ai:
        report = await service.diagnose(passive_audit)

    mock_ai.assert_not_called()
    assert report is not None
    assert report.invoked_ai is False
    assert report.used_fallback is True
    assert report.provider == "deterministic_fallback"


async def test_deterministic_diagnostic_french_evaluation_and_per_issue_details() -> None:
    broken_script = CapturedScript(
        url="https://config.gorgias.chat/bundle-loader/test.js",
        hostname="config.gorgias.chat",
        status_code=None,
        failure_reason="net::ERR_BLOCKED_BY_ORB",
        is_third_party=True,
        is_broken=True,
        app_name="Gorgias Helpdesk & Chat",
        viewport=ViewportProfile.MOBILE,
    )
    deprecated_script = CapturedScript(
        url="https://static.klaviyo.com/onsite/js/klaviyo.js?shop=boutique.myshopify.com",
        hostname="static.klaviyo.com",
        status_code=200,
        sha256="b" * 64,
        is_third_party=True,
        is_script_tag_2027=True,
        shop_param="boutique.myshopify.com",
        app_name="Klaviyo",
        viewport=ViewportProfile.MOBILE,
    )
    audit = StoreAuditResult(
        store_url="https://boutique.fr/",
        store_domain="boutique.fr",
        status=ScanStatus.INCIDENT_DETECTED,
        broken_scripts=[broken_script],
        deprecated_script_tags=[deprecated_script],
        scripts=[broken_script, deprecated_script],
        incidents=[
            DetectedIncident(
                incident_type=IncidentType.BROKEN_THIRD_PARTY_SCRIPT,
                severity=IncidentSeverity.MEDIUM,
                title="1 script tiers en erreur détecté",
                description="Gorgias bloqué",
                viewport=ViewportProfile.MOBILE,
                evidence={
                    "scripts": [
                        {
                            "url": broken_script.url,
                            "hostname": broken_script.hostname,
                            "failure_reason": "net::ERR_BLOCKED_BY_ORB",
                            "device": "mobile",
                            "app_name": "Gorgias Helpdesk & Chat",
                        }
                    ]
                },
            ),
            DetectedIncident(
                incident_type=IncidentType.SCRIPT_TAG_2027_DEPRECATED,
                severity=IncidentSeverity.HIGH,
                title="1 application avec ancien Shopify Script Tag",
                description="Klaviyo utilise ?shop=",
                viewport=ViewportProfile.MOBILE,
                evidence={"app_name": "Klaviyo"},
            ),
        ],
    )
    service = AIDiagnosticsService(
        settings=Settings(openai_api_key=None, anthropic_api_key=None, gemini_api_key=None)
    )
    report = await service.diagnose(audit)
    assert report is not None
    assert report.overall_assessment is not None
    assert report.overall_assessment.issue_count == 2
    assert 1 <= report.overall_assessment.risk_score <= 10
    assert "mars 2027" in report.executive_summary.lower()

    ids = {issue.id for issue in report.issues}
    assert ids == {"broken_scripts", "script_tags_2027"}

    broken_issue = next(i for i in report.issues if i.id == "broken_scripts")
    assert "bloqué par la sécurité du navigateur" in " ".join(broken_issue.technical_details)
    assert len(broken_issue.remediation_steps) >= 2
    assert broken_issue.risk_score >= 5
