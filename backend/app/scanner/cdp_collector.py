"""CDP runtime exception collector, JS script SHA-256 inspector, and jQuery analyzer."""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

import structlog
from playwright.async_api import BrowserContext, CDPSession, Page, Request, Response
from playwright.async_api import Error as PlaywrightError

from app.scanner.analyzer import is_benign_navigation_abort
from app.scanner.fingerprints import FingerprintMatcher
from app.scanner.models import (
    CapturedScript,
    FunnelStepName,
    JSErrorRecord,
    ViewportProfile,
    normalize_sha256,
)
from app.scanner.ssrf_guard import (
    classify_third_party,
    is_deprecated_script_tag_url,
    verify_playwright_response_peer_ip,
)

logger = structlog.get_logger(__name__)

# Regex matching core jQuery library files while excluding unrelated jQuery plugins
JQUERY_CORE_SCRIPT_RE = re.compile(
    r"(?:^|/)(?:jquery(?:[-.](?:\d+(?:\.\d+){1,2}|latest|slim|min))*\.(?:min\.)?js)(?:\?|$)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class CDPExceptionTracker:
    """Tracks runtime JS exceptions emitted over CDP `Runtime.exceptionThrown`."""

    session: CDPSession | None = None
    exceptions_by_step: dict[FunnelStepName, list[str]] = field(default_factory=dict)

    def record(self, step: FunnelStepName, message: str) -> None:
        cleaned = (message or "").strip()
        if not cleaned:
            return
        bucket = self.exceptions_by_step.setdefault(step, [])
        if cleaned not in bucket:
            bucket.append(cleaned)

    def get_step_exceptions(self, step: FunnelStepName) -> list[str]:
        return list(self.exceptions_by_step.get(step, []))

    async def detach_safely(self) -> None:
        if self.session is not None:
            try:
                await self.session.detach()
            except PlaywrightError:
                pass
            finally:
                self.session = None


async def attach_cdp_exception_listener(
    context: BrowserContext,
    page: Page,
    *,
    get_current_step: Callable[[], FunnelStepName],
    viewport: ViewportProfile,
    js_errors: list[JSErrorRecord],
) -> CDPExceptionTracker:
    """Attach a Chromium CDP `Runtime.exceptionThrown` listener deduplicated against `pageerror`."""
    tracker = CDPExceptionTracker()
    try:
        cdp = await context.new_cdp_session(page)
        await cdp.send("Runtime.enable")
        tracker.session = cdp

        def _on_exception_thrown(params: dict[str, Any]) -> None:
            details = params.get("exceptionDetails")
            if not isinstance(details, dict):
                return
            exc_obj = details.get("exception")
            description = ""
            if isinstance(exc_obj, dict):
                description = str(
                    exc_obj.get("description") or exc_obj.get("value") or ""
                ).strip()
            text = str(details.get("text") or "").strip()
            msg = description or text
            if not msg:
                return

            step = get_current_step()
            tracker.record(step, msg)

            already_recorded = any(
                existing.step == step and (msg in existing.message or existing.message in msg)
                for existing in js_errors
            )
            if not already_recorded:
                cls_name = (
                    str(exc_obj.get("className"))
                    if isinstance(exc_obj, dict) and exc_obj.get("className")
                    else "RuntimeException"
                )
                js_errors.append(
                    JSErrorRecord(
                        message=msg,
                        name=cls_name,
                        stack=description or None,
                        source="cdp:Runtime.exceptionThrown",
                        step=step,
                        viewport=viewport,
                    )
                )

        cdp.on("Runtime.exceptionThrown", _on_exception_thrown)
    except PlaywrightError as exc:
        logger.debug("cdp_session_attach_skipped", error=str(exc))

    return tracker


class ViewportTelemetryCollector:
    """Collects `pageerror`, JS script responses (SHA-256 + `?shop=`), and peer-IP SSRF telemetry."""

    def __init__(
        self,
        *,
        store_domain: str,
        viewport: ViewportProfile,
        fingerprints: FingerprintMatcher,
        get_current_step: Callable[[], FunnelStepName],
        is_checkout_guard_active: Callable[[], bool],
        is_main_frame_navigation: Callable[[Request], bool],
        record_checkout_hop: Callable[[str, int | None], bool],
        blocked_hijack_urls: set[str],
        proxy_enforces_peer_ip: bool = False,
    ) -> None:
        self._store_domain = store_domain
        self._viewport = viewport
        self._fingerprints = fingerprints
        self._get_current_step = get_current_step
        self._is_checkout_guard_active = is_checkout_guard_active
        self._is_main_frame_navigation = is_main_frame_navigation
        self._record_checkout_hop = record_checkout_hop
        self._blocked_hijack_urls = blocked_hijack_urls
        self._proxy_enforces_peer_ip = proxy_enforces_peer_ip

        self.captured_scripts: dict[str, CapturedScript] = {}
        self.js_errors: list[JSErrorRecord] = []
        self.ssrf_violations: list[tuple[str, str]] = []
        self.cdp_tracker: CDPExceptionTracker | None = None
        self._pending_tasks: list[asyncio.Task[Any]] = []

    async def attach(self, context: BrowserContext, page: Page) -> CDPExceptionTracker:
        """Wire CDP Runtime exceptions plus Playwright `pageerror`, `response`, and `requestfailed`."""
        self.cdp_tracker = await attach_cdp_exception_listener(
            context,
            page,
            get_current_step=self._get_current_step,
            viewport=self._viewport,
            js_errors=self.js_errors,
        )
        page.on("pageerror", self._on_page_error)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_request_failed)
        return self.cdp_tracker

    def _on_page_error(self, error: Exception) -> None:
        msg = str(error)
        step = self._get_current_step()
        if any(
            existing.step == step and (msg in existing.message or existing.message in msg)
            for existing in self.js_errors
        ):
            return
        self.js_errors.append(
            JSErrorRecord(
                message=msg,
                name=type(error).__name__,
                stack=getattr(error, "stack", None),
                source="pageerror",
                step=step,
                viewport=self._viewport,
            )
        )

    def _on_response(self, response: Response) -> None:
        if self._is_checkout_guard_active() and self._is_main_frame_navigation(response.request):
            if 300 <= response.status < 400 and "location" in response.headers:
                next_url = urljoin(response.url, response.headers["location"])
                self._record_checkout_hop(next_url, response.status)
            else:
                self._record_checkout_hop(response.url, response.status)

        task = asyncio.create_task(self._inspect_response(response))
        self._pending_tasks.append(task)

    async def _inspect_response(self, response: Response) -> None:
        try:
            # When traffic is pinned through SSRFEgressProxy on 127.0.0.1, Chromium reports the
            # loopback proxy socket as `response.server_addr()`; real upstream peer IP checking
            # and DNS pinning already happen inside SSRFEgressProxy before opening the tunnel.
            if not self._proxy_enforces_peer_ip:
                def _record_peer_block(u: str, r: str) -> None:
                    self.ssrf_violations.append((u, r))
                    logger.warning("peer_ip_rebinding", url=u, reason=r)

                if not await verify_playwright_response_peer_ip(
                    response,
                    on_blocked=_record_peer_block,
                ):
                    return
            req, url = response.request, response.url
            if not url.startswith("http"):
                return
            content_type = (response.headers.get("content-type") or "").lower()
            if not (
                req.resource_type == "script"
                or "javascript" in content_type
                or "ecmascript" in content_type
                or urlparse(url).path.lower().endswith(".js")
            ):
                return

            status_code = response.status
            host = (urlparse(url).hostname or "").lower().rstrip(".")
            third_party = classify_third_party(url, self._store_domain)
            is_script_tag_2027, shop_param = is_deprecated_script_tag_url(url, self._store_domain)
            is_broken = third_party and (status_code in (404, 410) or status_code >= 500)
            failure_reason = f"HTTP {status_code}" if is_broken else None

            sha256_hex: str | None = None
            size_bytes = 0
            if 200 <= status_code < 300:
                try:
                    body = await response.body()
                    size_bytes = len(body)
                    if size_bytes > 0:
                        sha256_hex = normalize_sha256(
                            hashlib.sha256(body).hexdigest(),
                            size_bytes=size_bytes,
                        )
                except PlaywrightError:
                    pass

            fp = self._fingerprints.match(url) if third_party else None
            self.captured_scripts[url] = CapturedScript(
                url=url,
                hostname=host,
                status_code=status_code,
                sha256=sha256_hex,
                size_bytes=size_bytes,
                content_type=content_type or None,
                is_third_party=third_party,
                is_script_tag_2027=is_script_tag_2027,
                shop_param=shop_param,
                is_broken=is_broken,
                failure_reason=failure_reason,
                app_name=fp.app_name if fp else None,
                app_category=fp.category if fp else None,
                migration_hint=fp.migration_guidance if fp else None,
                viewport=self._viewport,
            )
        except (PlaywrightError, ValueError, RuntimeError) as exc:  # pragma: no cover
            logger.debug("script_response_inspect_error", error=str(exc))

    def _on_request_failed(self, req: Request) -> None:
        if req.resource_type != "script":
            return
        if req.url in self._blocked_hijack_urls or not req.url.startswith("http"):
            return
        raw_failure: Any = req.failure
        failure_text = (
            str(raw_failure.get("errorText") or "")
            if isinstance(raw_failure, dict)
            else str(raw_failure or "")
        )
        if is_benign_navigation_abort(failure_text):
            return
        if not classify_third_party(req.url, self._store_domain):
            return
        if req.url not in self.captured_scripts:
            host = (urlparse(req.url).hostname or "").lower().rstrip(".")
            is_tag_2027, shop_param = is_deprecated_script_tag_url(req.url, self._store_domain)
            fp = self._fingerprints.match(req.url)
            self.captured_scripts[req.url] = CapturedScript(
                url=req.url,
                hostname=host,
                status_code=None,
                sha256=None,
                size_bytes=0,
                is_third_party=True,
                is_script_tag_2027=is_tag_2027,
                shop_param=shop_param,
                is_broken=True,
                failure_reason=failure_text or "Network request failed",
                app_name=fp.app_name if fp else None,
                app_category=fp.category if fp else None,
                migration_hint=fp.migration_guidance if fp else None,
                viewport=self._viewport,
            )

    async def flush_pending(self) -> None:
        if self._pending_tasks:
            await asyncio.gather(*self._pending_tasks, return_exceptions=True)
            self._pending_tasks.clear()

    async def detach(self) -> None:
        if self.cdp_tracker is not None:
            await self.cdp_tracker.detach_safely()


async def detect_duplicate_jquery(
    page: Page,
    scripts: list[CapturedScript],
) -> tuple[list[str], bool]:
    """Detect multiple core jQuery loads across network scripts and `window` globals."""
    jquery_script_urls = [
        s.url for s in scripts if JQUERY_CORE_SCRIPT_RE.search(urlparse(s.url).path)
    ]

    versions: list[str] = []
    try:
        dom_info: dict[str, Any] = await page.evaluate(
            """() => {
                const versions = new Set();
                if (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) {
                    versions.add(String(window.jQuery.fn.jquery));
                }
                if (window.$ && window.$.fn && window.$.fn.jquery) {
                    versions.add(String(window.$.fn.jquery));
                }
                if (window.__jqueryVersions && Array.isArray(window.__jqueryVersions)) {
                    for (const v of window.__jqueryVersions) versions.add(String(v));
                }
                const domScripts = Array.from(document.querySelectorAll('script[src]'))
                    .map(s => s.getAttribute('src') || '')
                    .filter(Boolean);
                return { versions: Array.from(versions), domScripts };
            }"""
        )
        versions.extend(dom_info.get("versions", []))
        for src in dom_info.get("domScripts", []):
            if JQUERY_CORE_SCRIPT_RE.search(urlparse(src).path) and src not in jquery_script_urls:
                jquery_script_urls.append(src)
    except PlaywrightError:
        pass

    for url in jquery_script_urls:
        match = re.search(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", url, re.IGNORECASE)
        if match and match.group(1) not in versions:
            versions.append(match.group(1))

    unique_jquery_loads = len(set(jquery_script_urls))
    is_duplicate = unique_jquery_loads >= 2 or len(set(versions)) >= 2
    return sorted(set(versions)), is_duplicate
