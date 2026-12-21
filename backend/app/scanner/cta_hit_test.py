"""Mobile `visualViewport` vs layout-viewport `elementFromPoint` CTA hit-test diagnostics.

Never uses `click(force=True)`:
- Distinguishes W3C layout-viewport `document.elementFromPoint(cx, cy)` from Playwright's
  `visualViewport.offsetTop` coordinate mismatch on mobile `390x844` (`innerHeight > visualViewport.height`).
- Dispatches real Chromium compositor pointer input (`touchscreen.tap` / `mouse.click`) ONLY when
  `document.elementFromPoint(cx, cy)` proves the CTA is unobstructed at its layout center.
- Surfaces genuine shopper-blocking overlays with exact DOM blocker metadata.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Locator, Page

from app.scanner.modal_dismiss import (
    dismiss_modals,
    is_geolocation_blocker,
    isolate_persistent_geolocation_overlay,
)


@dataclass(slots=True)
class HitTestDiagnosis:
    """Structured `elementFromPoint` and mobile `visualViewport` diagnosis at a CTA's center."""

    clickable_standard: bool
    scroll_viewport_desync: bool
    genuine_blocking_overlay: bool
    visual_x: float = 0.0
    visual_y: float = 0.0
    blocker_summary: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


async def diagnose_cta_hit_test(locator: Locator) -> HitTestDiagnosis:
    """Inspect layout-viewport `elementFromPoint(cx, cy)` vs `visualViewport` geometry on a CTA."""
    try:
        probe: dict[str, Any] = await locator.evaluate(
            """(el) => {
                const r = el.getBoundingClientRect();
                const vv = window.visualViewport;
                const vvH = vv ? vv.height : window.innerHeight;
                const vvW = vv ? vv.width : window.innerWidth;
                const vvTop = vv ? vv.offsetTop : 0;
                const vvLeft = vv ? vv.offsetLeft : 0;
                const vvScale = vv ? (vv.scale || 1) : 1;
                const ih = window.innerHeight;
                const iw = window.innerWidth;

                let effectivePos = 'static';
                let cur = el;
                while (cur && cur !== document.documentElement) {
                    const pos = window.getComputedStyle(cur).position;
                    if (pos === 'fixed' || pos === 'sticky') {
                        effectivePos = pos;
                        break;
                    }
                    cur = cur.parentElement;
                }

                const visLeft = Math.max(r.left, vvLeft + 2);
                const visRight = Math.min(r.right, vvLeft + vvW - 2);
                const visTop = Math.max(r.top, vvTop + 2);
                const visBottom = Math.min(r.bottom, vvTop + vvH - 2);
                const visW = visRight - visLeft;
                const visH = visBottom - visTop;

                const hasVisibleStrip = visW >= 10 && visH >= 10;
                const cx = hasVisibleStrip ? (visLeft + visRight) / 2 : (r.left + r.width / 2);
                const cy = hasVisibleStrip ? (visTop + visBottom) / 2 : (r.top + r.height / 2);
                const vx = (cx - vvLeft) * vvScale;
                const vy = (cy - vvTop) * vvScale;

                const inLayoutBounds = r.width > 0 && r.height > 0 && cx >= 1 && cx <= iw - 1 && cy >= 1 && cy <= ih - 1;
                const inVisualViewport = hasVisibleStrip && vx >= 1 && vx <= vvW - 1 && vy >= 1 && vy <= vvH - 1;

                const describeBlocker = (node) => {
                    if (!node) return null;
                    const hst = window.getComputedStyle(node);
                    const idPart = node.id ? `#${node.id}` : '';
                    const clsPart = node.className ? `.${String(node.className).trim().split(/\\s+/).slice(0, 2).join('.')}` : '';
                    const tidPart = node.getAttribute('data-testid') ? `[data-testid="${node.getAttribute('data-testid')}"]` : '';
                    return `${node.tagName.toLowerCase()}${idPart}${clsPart}${tidPart}(pos=${hst.position},z=${hst.zIndex})`;
                };

                // W3C CSSOM View: elementFromPoint uses layout-viewport coordinates (cx, cy)
                const hitLayout = inLayoutBounds ? document.elementFromPoint(cx, cy) : null;
                const layoutHitsSelf = !!hitLayout && (el === hitLayout || el.contains(hitLayout));

                // Playwright's injected actionability check passes visual (cx - vvLeft, cy - vvTop) to elementFromPoint
                const pwX = Math.min(Math.max(cx - vvLeft, 1), iw - 1);
                const pwY = Math.min(Math.max(cy - vvTop, 1), ih - 1);
                const hitPw = document.elementFromPoint(pwX, pwY);
                const pwHitsSelf = !!hitPw && (el === hitPw || el.contains(hitPw));

                const blocker = !layoutHitsSelf
                    ? describeBlocker(hitLayout)
                    : (!pwHitsSelf ? describeBlocker(hitPw) : null);

                return {
                    layoutHitsSelf,
                    pwHitsSelf,
                    inLayoutBounds,
                    inVisualViewport,
                    vx,
                    vy,
                    blockerSummary: blocker,
                    ctaRect: {
                        top: Math.round(r.top),
                        bottom: Math.round(r.bottom),
                        left: Math.round(r.left),
                        width: Math.round(r.width),
                        height: Math.round(r.height),
                    },
                    scrollY: Math.round(window.scrollY),
                    innerHeight: Math.round(ih),
                    innerWidth: Math.round(iw),
                    vvHeight: Math.round(vvH),
                    vvOffsetTop: Math.round(vvTop),
                    position: effectivePos,
                };
            }"""
        )
    except PlaywrightError as exc:
        return HitTestDiagnosis(
            clickable_standard=False,
            scroll_viewport_desync=False,
            genuine_blocking_overlay=False,
            blocker_summary=f"probe_error:{exc}",
        )

    layout_ok = bool(probe.get("layoutHitsSelf"))
    pw_ok = bool(probe.get("pwHitsSelf"))
    in_vv = bool(probe.get("inVisualViewport"))
    vv_top = int(probe.get("vvOffsetTop") or 0)
    ih = int(probe.get("innerHeight") or 0)
    vv_h = int(probe.get("vvHeight") or 0)

    clickable_standard = layout_ok and pw_ok and in_vv and (int(probe.get("ctaRect", {}).get("bottom", 0)) <= vv_top + vv_h)
    desync = layout_ok and in_vv and (not clickable_standard) and (vv_top > 1 or ih > vv_h + 2)
    genuine_overlay = (not layout_ok) and bool(probe.get("inLayoutBounds")) and bool(probe.get("blockerSummary"))

    return HitTestDiagnosis(
        clickable_standard=clickable_standard,
        scroll_viewport_desync=desync,
        genuine_blocking_overlay=genuine_overlay,
        visual_x=float(probe.get("vx") or 0.0),
        visual_y=float(probe.get("vy") or 0.0),
        blocker_summary=probe.get("blockerSummary"),
        details=probe,
    )


async def realign_document_scroll_for_cta(page: Page) -> None:
    """Scroll document naturally toward PDP purchase controls so sticky CTAs enter the visual viewport."""
    try:
        await page.evaluate(
            """() => {
                const anchor = document.querySelector(
                    '[data-testid^="pdp-size-"], fieldset, form[action*="/cart/add"], ' +
                    '[data-testid="pdp-productInformationContainer-read"], main h1'
                );
                if (anchor) {
                    const r = anchor.getBoundingClientRect();
                    const targetY = Math.max(240, window.scrollY + r.top - 180);
                    window.scrollTo({ top: targetY, left: 0, behavior: 'instant' });
                } else {
                    window.scrollTo({ top: Math.max(320, window.scrollY + 320), left: 0, behavior: 'instant' });
                }
            }"""
        )
        await page.wait_for_timeout(250)
    except PlaywrightError:
        pass


async def _dispatch_verified_compositor_tap(page: Page, x: float, y: float) -> None:
    """Send a real Chromium C++ compositor tap/click at visual coordinates `(x, y)` (never `force=True`)."""
    has_touch = bool(await page.evaluate("() => navigator.maxTouchPoints > 0 || 'ontouchstart' in window"))
    if has_touch:
        await page.touchscreen.tap(x, y)
    else:
        await page.mouse.click(x, y)


async def click_cta_without_force(
    page: Page,
    locator: Locator,
    *,
    timeout_ms: int = 4_000,
) -> tuple[bool, str | None]:
    """Click a CTA strictly without `force=True`, healing mobile viewport desync or diagnosing real overlays."""
    try:
        await locator.scroll_into_view_if_needed(timeout=2_000)
    except PlaywrightError:
        pass

    diag = await diagnose_cta_hit_test(locator)
    if diag.genuine_blocking_overlay:
        await dismiss_modals(page, send_escape=True)
        diag = await diagnose_cta_hit_test(locator)
        if diag.genuine_blocking_overlay and is_geolocation_blocker(diag.blocker_summary):
            await isolate_persistent_geolocation_overlay(page, cta_locator=locator)
            diag = await diagnose_cta_hit_test(locator)
        if diag.genuine_blocking_overlay:
            kind = (
                "geolocation_selector_blocks_cta"
                if is_geolocation_blocker(diag.blocker_summary)
                else "genuine_overlay_blocks_cta"
            )
            return (
                False,
                f"{kind}(blocker={diag.blocker_summary}, rect={diag.details.get('ctaRect')})",
            )

    if diag.scroll_viewport_desync:
        await realign_document_scroll_for_cta(page)
        try:
            await locator.scroll_into_view_if_needed(timeout=1_500)
        except PlaywrightError:
            pass
        diag = await diagnose_cta_hit_test(locator)
        if diag.genuine_blocking_overlay and is_geolocation_blocker(diag.blocker_summary):
            await dismiss_modals(page, send_escape=True)
            diag = await diagnose_cta_hit_test(locator)
            if diag.genuine_blocking_overlay and is_geolocation_blocker(diag.blocker_summary):
                await isolate_persistent_geolocation_overlay(page, cta_locator=locator)
                diag = await diagnose_cta_hit_test(locator)
        if diag.genuine_blocking_overlay:
            kind = (
                "geolocation_selector_blocks_cta"
                if is_geolocation_blocker(diag.blocker_summary)
                else "genuine_overlay_blocks_cta"
            )
            return (
                False,
                f"{kind}(blocker={diag.blocker_summary}, rect={diag.details.get('ctaRect')})",
            )
        if (
            diag.scroll_viewport_desync
            and bool(diag.details.get("layoutHitsSelf"))
            and bool(diag.details.get("inVisualViewport"))
        ):
            await _dispatch_verified_compositor_tap(page, diag.visual_x, diag.visual_y)
            return True, None

    try:
        await locator.click(timeout=timeout_ms)
        return True, None
    except PlaywrightError as exc:
        retry_diag = await diagnose_cta_hit_test(locator)
        if (
            retry_diag.scroll_viewport_desync
            and bool(retry_diag.details.get("layoutHitsSelf"))
            and bool(retry_diag.details.get("inVisualViewport"))
        ):
            await _dispatch_verified_compositor_tap(page, retry_diag.visual_x, retry_diag.visual_y)
            return True, None
        return (
            False,
            f"pointer_intercepted(blocker={retry_diag.blocker_summary}, rect={retry_diag.details.get('ctaRect')}, err={exc})",
        )
