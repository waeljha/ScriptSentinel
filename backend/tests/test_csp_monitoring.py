"""End-to-end & unit tests for CSP collector, normalization, triage, team alerts, and GitHub PR checks."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app.api.crypto import decrypt_secret, encrypt_secret, mask_webhook_url
from app.api.deps import get_ssrf_guard, get_team_alert_service
from app.config import Settings
from app.db.base import Base
from app.db.session import get_db_manager, reset_db_manager
from app.main import create_app
from app.scanner.ssrf_guard import SSRFGuard
from app.services.csp_analyzer import analyze_csp_change
from app.services.team_alerts import TeamAlertService, sign_webhook_body


async def _fake_dns(hostname: str, port: int) -> list[str]:
    if hostname in {"internal.corp", "localhost"}:
        return ["10.0.0.15"]
    return ["93.184.216.34"]


@pytest.fixture
async def csp_env(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    reset_db_manager()
    db_file = tmp_path / "csp_test.db"
    cfg = Settings(
        environment="test",
        secret_key="test-secret-key-for-csp-crypto-and-hmac",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        storage_backend="local",
        local_storage_dir=tmp_path / "storage",
        public_api_url="https://api.scriptsentinel.test",
        frontend_url="https://app.scriptsentinel.test",
        csp_max_payload_bytes=8192,
        csp_max_reports_per_request=20,
        csp_rate_limit_per_token_per_minute=20,
        csp_rate_limit_per_ip_per_minute=40,
        github_token="ghp_test_token_123",
    )
    db_manager = get_db_manager(cfg)
    async with db_manager.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    delivered_requests: list[tuple[str, dict[str, str], bytes]] = []

    def _mock_transport_handler(req: httpx.Request) -> httpx.Response:
        delivered_requests.append((str(req.url), dict(req.headers), req.content))
        if "api.github.com" in str(req.url) and "/pulls/" in str(req.url) and "/files" in str(req.url):
            patch = (
                '-  "value": "default-src \'self\'; script-src \'self\'; report-to csp-endpoint"\n'
                '+  "value": "default-src \'self\'; script-src \'self\' \'unsafe-inline\'"\n'
            )
            return httpx.Response(200, json=[{"filename": "vercel.json", "patch": patch}])
        return httpx.Response(200, json={"ok": True})

    guard = SSRFGuard(dns_resolver=_fake_dns)
    transport = httpx.MockTransport(_mock_transport_handler)
    alert_service = TeamAlertService(settings=cfg, ssrf_guard=guard, http_transport=transport)

    app = create_app(settings=cfg)
    app.dependency_overrides[get_ssrf_guard] = lambda: guard
    app.dependency_overrides[get_team_alert_service] = lambda: alert_service

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        yield {
            "client": client,
            "settings": cfg,
            "guard": guard,
            "transport": transport,
            "delivered": delivered_requests,
        }

    await db_manager.close()
    reset_db_manager()


async def _provision_tenant_and_project(
    client: AsyncClient, *, email: str, domain: str
) -> tuple[str, str]:
    t_resp = await client.post(
        "/api/v1/tenants",
        json={"name": f"Org {domain}", "email": email},
    )
    assert t_resp.status_code == 201
    api_key = t_resp.json()["api_key"]

    s_resp = await client.post(
        "/api/v1/stores",
        headers={"X-API-Key": api_key},
        json={"name": f"App {domain}", "url": f"https://{domain}/"},
    )
    assert s_resp.status_code == 201
    return api_key, s_resp.json()["id"]


def test_secret_crypto_roundtrip_and_tamper_detection() -> None:
    enc = encrypt_secret("https://hooks.slack.com/services/T0/B0/SECRET", secret_key="k1")
    assert enc.startswith("v2:")
    assert "SECRET" not in enc
    assert decrypt_secret(enc, secret_key="k1") == "https://hooks.slack.com/services/T0/B0/SECRET"

    with pytest.raises(ValueError):
        decrypt_secret(enc, secret_key="wrong-key")

    tampered = enc[:-2] + ("AA" if not enc.endswith("AA") else "BB")
    with pytest.raises(ValueError):
        decrypt_secret(tampered, secret_key="k1")

    host, hint = mask_webhook_url("https://hooks.slack.com/services/T000/B000/ABCD1234")
    assert host == "hooks.slack.com"
    assert "T000" not in hint
    assert hint.endswith("1234")


async def test_csp_collector_formats_grouping_sanitization_triage_and_isolation(
    csp_env: dict[str, Any],
) -> None:
    client: AsyncClient = csp_env["client"]
    key_a, store_a = await _provision_tenant_and_project(
        client, email="secops@acme.io", domain="app.acme.io"
    )
    key_b, _store_b = await _provision_tenant_and_project(
        client, email="ops@other.io", domain="app.other.io"
    )

    # 1. Fetch overview, collector URL, and platform snippets (HTTP, Cloudflare, Vercel, Netlify, GitHub)
    ov_resp = await client.get(
        f"/api/v1/stores/{store_a}/csp/overview", headers={"X-API-Key": key_a}
    )
    assert ov_resp.status_code == 200
    ov = ov_resp.json()
    collector_url = ov["collector_url"]
    assert collector_url.startswith("https://api.scriptsentinel.test/api/v1/csp/collect/csp_in_")
    token = collector_url.rsplit("/", 1)[-1]
    platforms = {s["platform"] for s in ov["snippets"]}
    assert {"http", "cloudflare", "vercel", "netlify", "github_actions"} <= platforms
    for snip in ov["snippets"]:
        if snip["platform"] != "github_actions":
            assert collector_url in snip["code"]

    # Cross-tenant isolation check
    iso_resp = await client.get(
        f"/api/v1/stores/{store_a}/csp/overview", headers={"X-API-Key": key_b}
    )
    assert iso_resp.status_code == 404

    # 2. Send legacy report-uri payload with sensitive query params, userinfo, and JWT in sample
    legacy_payload = {
        "csp-report": {
            "document-uri": "https://user:pass@app.acme.io/billing/123456?session=topsecret#hash",
            "violated-directive": "script-src 'self'",
            "effective-directive": "script-src",
            "blocked-uri": "https://cdn.tracker.io/sdk/550e8400-e29b-41d4-a716-446655440000/init.js?api_key=leak123",
            "source-file": "https://app.acme.io/assets/app.js?v=99",
            "line-number": 42,
            "column-number": 8,
            "script-sample": "const t='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig12345'; mail='alice@acme.io'",
            "disposition": "report",
        }
    }
    r1 = await client.post(
        f"/api/v1/csp/collect/{token}",
        content=json.dumps(legacy_payload),
        headers={"Content-Type": "application/csp-report"},
    )
    assert r1.status_code == 202
    assert r1.json()["accepted"] == 1
    assert r1.json()["new_groups"] == 1
    assert r1.headers.get("access-control-allow-origin") == "*"

    # 3. Send Reporting API (report-to) batch with:
    #    - same violation from a DIFFERENT page & different UUID (should merge into same group!)
    #    - a non-CSP deprecation item (should be ignored)
    #    - a malformed item (should not cause 500)
    #    - a spoofed documentURL from another domain (still strictly attached to store_a via token!)
    report_to_batch = [
        {
            "type": "csp-violation",
            "url": "https://app.acme.io/settings?token=abc",
            "body": {
                "documentURL": "https://app.acme.io/settings?token=abc",
                "effectiveDirective": "script-src",
                "violatedDirective": "script-src 'self'",
                "blockedURL": "https://cdn.tracker.io/sdk/11111111-2222-3333-4444-555555555555/init.js?v=2",
                "disposition": "report",
            },
        },
        {"type": "deprecation", "url": "https://app.acme.io/", "body": {"id": "old-api"}},
        "not-a-dict",
        {
            "type": "csp-violation",
            "url": "https://spoofed.other-domain.io/login",
            "body": {
                "documentURL": "https://spoofed.other-domain.io/login",
                "effectiveDirective": "img-src",
                "blockedURL": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
                "disposition": "enforce",
            },
        },
    ]
    r2 = await client.post(
        f"/api/v1/csp/collect/{token}",
        content=json.dumps(report_to_batch),
        headers={"Content-Type": "application/reports+json"},
    )
    assert r2.status_code == 202
    body2 = r2.json()
    assert body2["accepted"] == 2
    assert body2["ignored"] == 1
    assert body2["malformed"] == 1
    assert body2["new_groups"] == 1

    # Malformed non-JSON payload never causes 500
    r_bad = await client.post(
        f"/api/v1/csp/collect/{token}",
        content=b"{not valid json",
        headers={"Content-Type": "application/csp-report"},
    )
    assert r_bad.status_code == 202
    assert r_bad.json()["malformed"] == 1

    # Oversized payload rejected cleanly with 413
    r_big = await client.post(
        f"/api/v1/csp/collect/{token}",
        content=b"a" * 9000,
        headers={"Content-Type": "application/json"},
    )
    assert r_big.status_code == 413

    # Unknown token returns 404
    r_unknown = await client.post("/api/v1/csp/collect/csp_in_invalid_token_123456", json={})
    assert r_unknown.status_code == 404

    # 4. Verify grouping, PII stripping, and filtering
    v_resp = await client.get(
        f"/api/v1/stores/{store_a}/csp/violations", headers={"X-API-Key": key_a}
    )
    assert v_resp.status_code == 200
    v_data = v_resp.json()
    assert v_data["total"] == 2
    assert set(v_data["directives"]) == {"img-src", "script-src"}

    script_group = next(g for g in v_data["items"] if g["effective_directive"] == "script-src")
    assert script_group["occurrences_count"] == 2
    assert script_group["blocked_resource"] == "https://cdn.tracker.io/sdk/:uuid/init.js"
    assert "leak123" not in script_group["blocked_resource"]
    assert "topsecret" not in (script_group["sample_document_path"] or "")
    assert "user:pass" not in (script_group["sample_document_path"] or "")
    assert "[redacted-jwt]" in (script_group["sample_script_snippet"] or "")
    assert "[redacted-email]" in (script_group["sample_script_snippet"] or "")

    # Filter by directive
    f_resp = await client.get(
        f"/api/v1/stores/{store_a}/csp/violations?directive=img-src&disposition=enforce",
        headers={"X-API-Key": key_a},
    )
    assert f_resp.status_code == 200
    assert f_resp.json()["total"] == 1
    assert f_resp.json()["items"][0]["blocked_resource"] == "data:"

    # 5. Triage -> resolved -> regression reopens to new
    patch_resp = await client.patch(
        f"/api/v1/stores/{store_a}/csp/violations/{script_group['id']}",
        headers={"X-API-Key": key_a},
        json={"status": "resolved", "triage_notes": "Removed tracker snippet in PR #88"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "resolved"
    assert patch_resp.json()["triage_notes"] == "Removed tracker snippet in PR #88"

    # Send same violation again -> automatically reopens to `new`
    r3 = await client.post(
        f"/api/v1/csp/collect/{token}",
        content=json.dumps(legacy_payload),
        headers={"Content-Type": "application/csp-report"},
    )
    assert r3.status_code == 202
    v_after = await client.get(
        f"/api/v1/stores/{store_a}/csp/violations?directive=script-src",
        headers={"X-API-Key": key_a},
    )
    assert v_after.json()["items"][0]["status"] == "new"
    assert v_after.json()["items"][0]["occurrences_count"] == 3

    # 6. Coverage shows distinct sanitized pages + honest non-exhaustive disclaimer
    cov_resp = await client.get(
        f"/api/v1/stores/{store_a}/csp/coverage", headers={"X-API-Key": key_a}
    )
    assert cov_resp.status_code == 200
    cov = cov_resp.json()
    assert cov["summary"]["observed_pages_count"] == 3
    assert "exhaustif" in cov["summary"]["coverage_disclaimer"].lower()
    urls = {p["normalized_url"] for p in cov["pages"]}
    assert "https://app.acme.io/billing/:id" in urls
    assert "https://app.acme.io/settings" in urls
    assert all("?" not in u for u in urls)

    # 7. Token rotation invalidates old URL immediately
    rot_resp = await client.post(
        f"/api/v1/stores/{store_a}/csp/rotate-token", headers={"X-API-Key": key_a}
    )
    assert rot_resp.status_code == 200
    new_token = rot_resp.json()["collector_url"].rsplit("/", 1)[-1]
    assert new_token != token

    r_old = await client.post(f"/api/v1/csp/collect/{token}", json=legacy_payload)
    assert r_old.status_code == 404
    r_new = await client.post(f"/api/v1/csp/collect/{new_token}", json=legacy_payload)
    assert r_new.status_code == 202

    # 8. Guided onboarding test violation endpoint injects a realistic synthetic violation
    test_viol = await client.post(
        f"/api/v1/stores/{store_a}/csp/test-violation",
        headers={"X-API-Key": key_a},
    )
    assert test_viol.status_code == 202
    assert test_viol.json()["accepted"] == 1
    assert test_viol.json()["new_groups"] == 1


async def test_team_alerts_slack_teams_webhook_hmac_and_anti_noise(
    csp_env: dict[str, Any],
) -> None:
    client: AsyncClient = csp_env["client"]
    delivered: list[tuple[str, dict[str, str], bytes]] = csp_env["delivered"]
    key_a, store_a = await _provision_tenant_and_project(
        client, email="alerts@saas.io", domain="portal.saas.io"
    )

    # SSRF guard blocks private/HTTP webhook destinations
    bad_dest = await client.post(
        f"/api/v1/stores/{store_a}/alert-destinations",
        headers={"X-API-Key": key_a},
        json={
            "channel": "webhook",
            "name": "Internal SSRF",
            "target_url": "https://internal.corp/hook",
        },
    )
    assert bad_dest.status_code == 422

    # Create Slack, Teams, and HMAC-signed Generic Webhook destinations
    slack_resp = await client.post(
        f"/api/v1/stores/{store_a}/alert-destinations",
        headers={"X-API-Key": key_a},
        json={
            "channel": "slack",
            "name": "#csp-prod",
            "target_url": "https://hooks.slack.com/services/T1/B2/SECRET99",
            "min_occurrences": 1,
            "cooldown_minutes": 60,
        },
    )
    assert slack_resp.status_code == 201
    assert "SECRET99" not in json.dumps(slack_resp.json())

    teams_resp = await client.post(
        f"/api/v1/stores/{store_a}/alert-destinations",
        headers={"X-API-Key": key_a},
        json={
            "channel": "teams",
            "name": "Teams SecOps",
            "target_url": "https://prod.westus.logic.azure.com/workflows/abc12345",
            "min_occurrences": 1,
            "cooldown_minutes": 60,
        },
    )
    assert teams_resp.status_code == 201

    webhook_secret = "whsec_super_secret_key_123"
    wh_resp = await client.post(
        f"/api/v1/stores/{store_a}/alert-destinations",
        headers={"X-API-Key": key_a},
        json={
            "channel": "webhook",
            "name": "SIEM Collector",
            "target_url": "https://siem.saas.io/events/csp-ingest",
            "signing_secret": webhook_secret,
            "min_occurrences": 1,
            "cooldown_minutes": 60,
        },
    )
    assert wh_resp.status_code == 201
    wh_id = wh_resp.json()["id"]
    assert wh_resp.json()["has_signing_secret"] is True
    assert webhook_secret not in json.dumps(wh_resp.json())

    # Trigger a real CSP violation -> dispatches ONCE to all 3 destinations
    ov = (
        await client.get(
            f"/api/v1/stores/{store_a}/csp/overview", headers={"X-API-Key": key_a}
        )
    ).json()
    token = ov["collector_url"].rsplit("/", 1)[-1]

    report = {
        "csp-report": {
            "document-uri": "https://portal.saas.io/dashboard",
            "effective-directive": "connect-src",
            "blocked-uri": "https://evil-collector.io/exfil",
            "disposition": "enforce",
        }
    }
    res1 = await client.post(f"/api/v1/csp/collect/{token}", json=report)
    assert res1.status_code == 202
    assert len(delivered) == 3

    # Verify Teams Adaptive Card & Generic Webhook HMAC-SHA256 signature
    teams_call = next(c for c in delivered if "logic.azure.com" in c[0])
    teams_json = json.loads(teams_call[2].decode("utf-8"))
    assert teams_json["attachments"][0]["content"]["type"] == "AdaptiveCard"

    wh_call = next(c for c in delivered if "siem.saas.io" in c[0])
    wh_headers = {k.lower(): v for k, v in wh_call[1].items()}
    assert wh_headers["x-scriptsentinel-event"] == "csp.violation.alert"
    expected_sig = sign_webhook_body(wh_call[2], signing_secret=webhook_secret)
    assert wh_headers["x-scriptsentinel-signature"] == expected_sig
    wh_json = json.loads(wh_call[2].decode("utf-8"))
    assert "Nouvelle violation CSP" in wh_json["reason"]

    # Second identical report within cooldown window -> ZERO duplicate notifications!
    res2 = await client.post(f"/api/v1/csp/collect/{token}", json=report)
    assert res2.status_code == 202
    assert len(delivered) == 3

    # Explicit test endpoint sends a live test alert
    test_resp = await client.post(
        f"/api/v1/stores/{store_a}/alert-destinations/{wh_id}/test",
        headers={"X-API-Key": key_a},
    )
    assert test_resp.status_code == 200
    assert test_resp.json()["status"] == "sent"
    assert len(delivered) == 4


async def test_github_pr_check_analyzer_and_signed_webhook(csp_env: dict[str, Any]) -> None:
    client: AsyncClient = csp_env["client"]
    key_a, store_a = await _provision_tenant_and_project(
        client, email="dev@b2b.io", domain="app.b2b.io"
    )

    # 1. Unit check on CSP analyzer with unified diff
    diff_sample = (
        '-Content-Security-Policy: default-src \'self\'; script-src \'self\'; report-to csp-endpoint\n'
        '+Content-Security-Policy: default-src \'self\'; script-src \'self\' \'unsafe-inline\' http://insecure.cdn.io\n'
    )
    analysis = analyze_csp_change(diff_text=diff_sample)
    assert analysis.verdict == "fail"
    rule_ids = {f.rule_id for f in analysis.findings}
    assert "csp_added_unsafe_inline" in rule_ids
    assert "csp_added_http_source" in rule_ids
    assert "csp_removed_reporting" in rule_ids
    assert "Contrôle CSP de la Pull Request" in analysis.markdown_comment

    # 2. Configure GitHub integration + run API PR check
    gh_secret = "gh_wh_secret_98765"
    put_resp = await client.put(
        f"/api/v1/stores/{store_a}/github",
        headers={"X-API-Key": key_a},
        json={
            "repository": "acme/web-app",
            "default_branch": "main",
            "webhook_secret": gh_secret,
            "is_enabled": True,
        },
    )
    assert put_resp.status_code == 200
    assert put_resp.json()["has_webhook_secret"] is True
    assert gh_secret not in json.dumps(put_resp.json())

    check_resp = await client.post(
        f"/api/v1/stores/{store_a}/csp/pr-check",
        headers={"X-API-Key": key_a},
        json={
            "base_policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
            "head_policy": "default-src 'self'; script-src 'self' https://js.stripe.com; object-src 'none'; base-uri 'self'",
            "pr_number": 42,
        },
    )
    assert check_resp.status_code == 200
    assert check_resp.json()["verdict"] == "pass"
    assert check_resp.json()["directive_changes"][0]["added_sources"] == ["https://js.stripe.com"]

    # 3. GitHub webhook rejects invalid signature with 401
    gh_payload = json.dumps(
        {
            "action": "opened",
            "repository": {"full_name": "acme/web-app"},
            "pull_request": {"number": 99},
        }
    ).encode("utf-8")
    bad_wh = await client.post(
        "/api/v1/integrations/github/webhook",
        content=gh_payload,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": "sha256=deadbeef",
        },
    )
    assert bad_wh.status_code == 401

    # 4. Valid HMAC signature is verified (we test handler directly with mock transport to avoid live GitHub call)
    from app.db.session import get_db_manager
    from app.services.github_pr_check import handle_github_pull_request_webhook

    valid_sig = "sha256=" + hmac.new(gh_secret.encode("utf-8"), gh_payload, hashlib.sha256).hexdigest()
    async with get_db_manager(csp_env["settings"]).session_factory() as session:
        code, result = await handle_github_pull_request_webhook(
            session,
            raw_body=gh_payload,
            payload=json.loads(gh_payload.decode("utf-8")),
            signature_header=valid_sig,
            settings=csp_env["settings"],
            ssrf_guard=csp_env["guard"],
            http_transport=csp_env["transport"],
        )
    assert code == 200
    assert result["handled"] is True
    assert result["verdict"] == "fail"
    assert result["comment_posted"] is True


async def test_live_csp_capture_cross_reference_and_minimal_pr_patch(
    csp_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client: AsyncClient = csp_env["client"]
    guard: SSRFGuard = csp_env["guard"]
    key_a, store_a = await _provision_tenant_and_project(
        client, email="patch@saas.io", domain="app.patch.io"
    )

    # 1. Mock live production response with Enforce CSP (containing a per-request nonce!) + Reporting-Endpoints
    async def _mock_safe_get(url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(
            200,
            request=httpx.Request("GET", url),
            headers={
                "Content-Security-Policy": (
                    "default-src 'self'; "
                    "script-src 'self' 'nonce-rAnd0mSecretNonce' https://js.stripe.com; "
                    "object-src 'none'; base-uri 'self'"
                ),
                "Reporting-Endpoints": 'csp-endpoint="https://api.scriptsentinel.test/api/v1/csp/collect/demo"',
            },
            text="<html></html>",
        )

    monkeypatch.setattr(guard, "safe_get", _mock_safe_get)

    # 2. Send 3 distinct CSP violations:
    #    - https://cdn.widget.io/v2/sdk.js (missing -> safe minimal origin addition)
    #    - https://js.stripe.com/v3/ (already allowed by live CSP -> already_covered_count)
    #    - inline script (unsafe -> manual_actions, NEVER auto-adds 'unsafe-inline')
    ov = (
        await client.get(
            f"/api/v1/stores/{store_a}/csp/overview", headers={"X-API-Key": key_a}
        )
    ).json()
    token = ov["collector_url"].rsplit("/", 1)[-1]

    batch = [
        {
            "type": "csp-violation",
            "body": {
                "documentURL": "https://app.patch.io/checkout",
                "effectiveDirective": "script-src-elem",
                "blockedURL": "https://cdn.widget.io/v2/sdk.js?key=secret",
                "disposition": "enforce",
            },
        },
        {
            "type": "csp-violation",
            "body": {
                "documentURL": "https://app.patch.io/checkout",
                "effectiveDirective": "script-src",
                "blockedURL": "https://js.stripe.com/v3/",
                "disposition": "enforce",
            },
        },
        {
            "type": "csp-violation",
            "body": {
                "documentURL": "https://app.patch.io/checkout",
                "effectiveDirective": "script-src",
                "blockedURL": "inline",
                "disposition": "enforce",
            },
        },
    ]
    c_resp = await client.post(
        f"/api/v1/csp/collect/{token}",
        content=json.dumps(batch),
        headers={"Content-Type": "application/reports+json"},
    )
    assert c_resp.status_code == 202

    # 3. Trigger live production header capture & verify nonce redaction + minimal patch
    fetch_resp = await client.post(
        f"/api/v1/stores/{store_a}/csp/fetch-policy", headers={"X-API-Key": key_a}
    )
    assert fetch_resp.status_code == 200
    patch = fetch_resp.json()

    assert patch["observed_mode"] == "enforce"
    assert "rAnd0mSecretNonce" not in (patch["enforce_header"] or "")
    assert "'nonce-<redacted>'" in (patch["enforce_header"] or "")
    assert patch["active_violations_considered"] == 3
    assert patch["already_covered_count"] == 1
    assert len(patch["proposed_additions"]) == 1
    assert patch["proposed_additions"][0]["directive"] == "script-src"
    assert patch["proposed_additions"][0]["source_to_add"] == "https://cdn.widget.io"

    # Inline violation is never auto-whitelisted as 'unsafe-inline'
    assert "'unsafe-inline'" not in patch["suggested_policy"]
    assert len(patch["manual_actions"]) == 1
    assert patch["manual_actions"][0]["blocked_resource"] == "inline"

    # Suggested policy includes minimal origin & reporting directives with PASS verdict
    assert "https://cdn.widget.io" in patch["suggested_policy"]
    assert "report-uri " in patch["suggested_policy"]
    assert "report-to csp-endpoint" in patch["suggested_policy"]
    assert patch["analysis"]["verdict"] == "pass"
    assert "```diff" in patch["pr_markdown"]

    # 4. Subsequent GET /patch-suggestion returns the persisted observed headers
    get_resp = await client.get(
        f"/api/v1/stores/{store_a}/csp/patch-suggestion", headers={"X-API-Key": key_a}
    )
    assert get_resp.status_code == 200
    assert get_resp.json()["observed_mode"] == "enforce"
    assert get_resp.json()["captured_at"] is not None


async def test_audit_pipeline_persists_playwright_csp_headers_and_synthetic_pages(
    csp_env: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Verify AuditPipeline persists Playwright-captured CSP headers on Store and synthetic pages in coverage."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    from app.db.csp_models import CspObservedPage
    from app.db.models import AuditRun, RunTrigger, Store
    from app.db.session import get_db_manager
    from app.scanner.models import (
        FunnelStepName,
        FunnelStepResult,
        ObservedCspHeaders,
        ScanStatus,
        StoreAuditResult,
        ViewportProfile,
        ViewportScanResult,
    )
    from app.services.ai_diagnostics import AIDiagnosticsService
    from app.services.audit_pipeline import AuditPipeline
    from app.services.storage import S3StorageClient

    client: AsyncClient = csp_env["client"]
    key_a, store_a_str = await _provision_tenant_and_project(
        client, email="pw-csp@saas.io", domain="shop.pw-csp.io"
    )
    now = datetime.now(UTC)

    class _StubAuditor:
        async def audit_store(self, *args: Any, **kwargs: Any) -> StoreAuditResult:
            obs = ObservedCspHeaders(
                enforce_header="default-src 'self'; script-src 'self' https://cdn.shopify.com",
                report_only_header=None,
                reporting_endpoints='csp-endpoint="https://api.scriptsentinel.test/api/v1/csp/collect/demo"',
                source_url="https://shop.pw-csp.io/",
                captured_at=now,
            )
            return StoreAuditResult(
                store_url="https://shop.pw-csp.io/",
                store_domain="shop.pw-csp.io",
                status=ScanStatus.HEALTHY,
                started_at=now,
                finished_at=now,
                duration_ms=420,
                observed_csp_headers=obs,
                viewport_results=[
                    ViewportScanResult(
                        viewport=ViewportProfile.DESKTOP,
                        width=1280,
                        height=800,
                        status=ScanStatus.HEALTHY,
                        store_url="https://shop.pw-csp.io/",
                        observed_csp_headers=obs,
                        steps=[
                            FunnelStepResult(
                                step=FunnelStepName.HOME,
                                success=True,
                                url="https://shop.pw-csp.io/?utm_source=test",
                                duration_ms=200,
                            ),
                            FunnelStepResult(
                                step=FunnelStepName.PRODUCT,
                                success=True,
                                url="https://shop.pw-csp.io/products/demo-item?variant=123",
                                duration_ms=220,
                            ),
                        ],
                    )
                ],
            )

    async def _fake_ai_readiness(_url: str) -> dict[str, Any]:
        return {"status": "ok"}

    pipeline = AuditPipeline(
        auditor=_StubAuditor(),  # type: ignore[arg-type]
        storage=S3StorageClient(settings=csp_env["settings"]),
        ai_diagnostics=AIDiagnosticsService(settings=csp_env["settings"]),
        ai_readiness_scanner=_fake_ai_readiness,
    )

    async with get_db_manager(csp_env["settings"]).session_factory() as session:
        store = (
            await session.execute(select(Store).where(Store.domain == "shop.pw-csp.io"))
        ).scalar_one()
        run = AuditRun(
            store_id=store.id,
            tenant_id=store.tenant_id,
            public_token="tok_pw_csp_12345",
            trigger=RunTrigger.MANUAL.value,
            store_url=store.url,
            store_domain=store.domain,
            status="pending",
            report_payload={},
            partial_results={},
            started_at=now,
            created_at=now,
        )
        session.add(run)
        await session.commit()
        await session.refresh(run)

        await pipeline.execute_run(
            session,
            run,
            store=store,
            require_consensus=False,
            keep_video_always=False,
        )
        await session.refresh(store)
        await session.refresh(run)

        assert store.observed_csp_header == "default-src 'self'; script-src 'self' https://cdn.shopify.com"
        assert store.observed_csp_captured_at is not None
        assert run.report_payload["observed_csp_headers"]["enforce_header"] == store.observed_csp_header

        pages = (
            (
                await session.execute(
                    select(CspObservedPage).where(CspObservedPage.store_id == store.id)
                )
            )
            .scalars()
            .all()
        )
        urls = {p.normalized_url for p in pages}
        assert "https://shop.pw-csp.io/" in urls
        assert "https://shop.pw-csp.io/products/demo-item" in urls
        assert all(p.source == "synthetic_scan" for p in pages)
        assert all("?" not in u for u in urls)

    # Confirm API patch-suggestion reflects the Playwright-captured header
    resp = await client.get(
        f"/api/v1/stores/{store_a_str}/csp/patch-suggestion", headers={"X-API-Key": key_a}
    )
    assert resp.status_code == 200
    assert resp.json()["observed_mode"] == "enforce"
    assert "cdn.shopify.com" in (resp.json()["enforce_header"] or "")
