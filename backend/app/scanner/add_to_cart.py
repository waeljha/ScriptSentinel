"""4-stage self-healing Shopify Add-to-Cart cascade with mobile hit-test guard & headless support."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Locator, Page

from app.scanner.cart_verifier import (
    CartStateProof,
    HeadlessCartMutationTracker,
    poll_cart_state_after_click,
    read_cart_badge_count,
    verify_cart_state,
)
from app.scanner.catalog_discovery import (
    resolve_available_variant_on_product_page,
    select_available_variant_option_if_needed,
)
from app.scanner.cta_hit_test import click_cta_without_force
from app.scanner.modal_dismiss import dismiss_modals
from app.scanner.models import CheckoutFlowRecipe

ATC_ARIA_NAME_RE = re.compile(
    r"add to (cart|bag|basket)|ajouter au panier|commander",
    re.IGNORECASE,
)

SHOPIFY_FORM_SUBMIT_SELECTOR = (
    'form[action*="/cart/add"] button[type="submit"], '
    'form[action*="/cart/add"] input[type="submit"]'
)


@dataclass(slots=True)
class AddToCartOutcome:
    """Detailed outcome of the 4-stage self-healing Add-to-Cart cascade."""

    success: bool
    strategy: str | None = None
    selector: str | None = None
    item_count: int = 0
    proof_source: str = "none"
    variant_id: int | None = None
    cache_failed: bool = False
    attempts_log: list[str] = field(default_factory=list)
    error: str | None = None


async def _inject_cart_add_js(page: Page, variant_id: int) -> tuple[bool, int, str]:
    """Execute native Shopify `POST /cart/add.js` inside the page context."""
    try:
        res: dict[str, Any] = await page.evaluate(
            """async (vid) => {
                try {
                    const resp = await fetch('/cart/add.js', {
                        method: 'POST',
                        credentials: 'same-origin',
                        headers: {
                            'Content-Type': 'application/json',
                            'Accept': 'application/json',
                            'X-Requested-With': 'XMLHttpRequest',
                        },
                        body: JSON.stringify({ items: [{ id: Number(vid), quantity: 1 }] }),
                    });
                    return { ok: resp.ok, status: resp.status };
                } catch (err) {
                    return { ok: false, status: 0, error: String(err) };
                }
            }""",
            variant_id,
        )
        status = int(res.get("status") or 0)
        detail = f"HTTP {status}" if status else str(res.get("error") or "fetch_error")
        return bool(res.get("ok")), status, detail
    except PlaywrightError as exc:
        return False, 0, str(exc)


async def _replay_cached_atc(
    page: Page,
    *,
    cached_recipe: CheckoutFlowRecipe,
    effective_variant_id: int | None,
    attempts_log: list[str],
) -> tuple[AddToCartOutcome | None, CartStateProof | None]:
    """Replay memorized ATC recipe; return `(outcome_if_succeeded, observed_cart_proof)`."""
    await dismiss_modals(page)
    cached_vid = effective_variant_id or cached_recipe.variant_id
    if cached_recipe.atc_strategy == "cart_add_js_api" and cached_vid is not None:
        api_ok, _, api_detail = await _inject_cart_add_js(page, cached_vid)
        await page.wait_for_timeout(300)
        proof = await verify_cart_state(page)
        attempts_log.append(
            f"step0_cache(cart_add_js_api:{cached_vid}) -> {api_detail}, item_count={proof.item_count}"
        )
        if api_ok and proof.has_items:
            return (
                AddToCartOutcome(
                    success=True,
                    strategy="cart_add_js_api",
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=cached_vid,
                    attempts_log=attempts_log,
                ),
                proof,
            )
        return None, proof

    if cached_recipe.atc_selector:
        loc = page.locator(cached_recipe.atc_selector).first
        if await loc.count() > 0 and await loc.is_visible():
            await select_available_variant_option_if_needed(page, only_if_unselected=True)
            baseline_badge = await read_cart_badge_count(page)
            with HeadlessCartMutationTracker(page) as tracker:
                clicked_ok, click_err = await click_cta_without_force(page, loc, timeout_ms=3_500)
                cached_proof = (
                    await poll_cart_state_after_click(
                        page, baseline_badge_count=baseline_badge, tracker=tracker
                    )
                    if clicked_ok
                    else None
                )
            attempts_log.append(
                f"step0_cache({cached_recipe.atc_selector}) -> "
                f"{click_err or (f'item_count={cached_proof.item_count}' if cached_proof else 'not_clicked')}"
            )
            if clicked_ok and cached_proof and cached_proof.has_items:
                return (
                    AddToCartOutcome(
                        success=True,
                        strategy=cached_recipe.atc_strategy,
                        selector=cached_recipe.atc_selector,
                        item_count=cached_proof.item_count,
                        proof_source=cached_proof.proof_source,
                        variant_id=effective_variant_id,
                        attempts_log=attempts_log,
                    ),
                    cached_proof,
                )
            return None, cached_proof
        attempts_log.append(f"step0_cache({cached_recipe.atc_selector}) -> not_visible")
    return None, None


async def add_to_cart_self_healing(
    page: Page,
    *,
    variant_id: int | None = None,
    cached_recipe: CheckoutFlowRecipe | None = None,
) -> AddToCartOutcome:
    """Execute the 4-stage self-healing Add-to-Cart cascade with `/cart.js` or headless cart proof."""
    attempts_log: list[str] = []
    cache_failed = False
    observed_cart_proof: CartStateProof | None = None
    blocking_overlay_diagnosis: str | None = None

    _, resolved_variant_id = await resolve_available_variant_on_product_page(
        page, initial_variant_id=variant_id
    )
    effective_variant_id = variant_id or resolved_variant_id

    if cached_recipe and (
        cached_recipe.atc_strategy == "cart_add_js_api" or bool(cached_recipe.atc_selector)
    ):
        cached_outcome, observed_cart_proof = await _replay_cached_atc(
            page, cached_recipe=cached_recipe, effective_variant_id=effective_variant_id, attempts_log=attempts_log
        )
        if cached_outcome is not None:
            return cached_outcome
        cache_failed = True

    await dismiss_modals(page)
    preselected_sel = await select_available_variant_option_if_needed(page, only_if_unselected=True)
    if preselected_sel:
        attempts_log.append(f"preselect_variant({preselected_sel})")

    try:
        aria_buttons = page.get_by_role("button", name=ATC_ARIA_NAME_RE)
        found_visible_aria = False
        for idx in range(min(await aria_buttons.count(), 5)):
            btn = aria_buttons.nth(idx)
            if not await btn.is_visible() or not await btn.is_enabled():
                continue
            found_visible_aria = True
            derived_selector = await _derive_replay_selector(btn)
            baseline_badge = await read_cart_badge_count(page)

            with HeadlessCartMutationTracker(page) as tracker:
                clicked_ok, click_err = await click_cta_without_force(page, btn, timeout_ms=4_000)
                if not clicked_ok:
                    blocking_overlay_diagnosis = click_err
                    attempts_log.append(
                        f"step1_aria_button({derived_selector or 'role=button'}) -> {click_err}"
                    )
                    continue
                proof = await poll_cart_state_after_click(
                    page, baseline_badge_count=baseline_badge, tracker=tracker
                )
                observed_cart_proof = proof
                if not proof.has_items and not preselected_sel:
                    selected_size = await select_available_variant_option_if_needed(page)
                    if selected_size and await btn.is_visible() and await btn.is_enabled():
                        retry_ok, _ = await click_cta_without_force(page, btn, timeout_ms=4_000)
                        if retry_ok:
                            proof = await poll_cart_state_after_click(
                                page, baseline_badge_count=baseline_badge, tracker=tracker
                            )
                            observed_cart_proof = proof

            attempts_log.append(
                f"step1_aria_button({derived_selector or 'role=button'}) -> "
                f"item_count={proof.item_count} ({proof.proof_source})"
            )
            if proof.has_items:
                return AddToCartOutcome(
                    success=True,
                    strategy="aria_button",
                    selector=derived_selector,
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=effective_variant_id,
                    cache_failed=cache_failed,
                    attempts_log=attempts_log,
                )
            break
        if not found_visible_aria:
            attempts_log.append("step1_aria_button -> no_visible_button")
    except PlaywrightError as exc:
        attempts_log.append(f"step1_aria_button -> error:{exc}")

    # Stage 2: Standard Shopify Form Submit (`form[action*="/cart/add"]`)
    await dismiss_modals(page)
    try:
        form_submits = page.locator(SHOPIFY_FORM_SUBMIT_SELECTOR)
        found_visible_form = False
        for idx in range(min(await form_submits.count(), 5)):
            sub = form_submits.nth(idx)
            if not await sub.is_visible() or not await sub.is_enabled():
                continue
            found_visible_form = True
            baseline_badge = await read_cart_badge_count(page)
            with HeadlessCartMutationTracker(page) as tracker:
                clicked_ok, click_err = await click_cta_without_force(page, sub, timeout_ms=4_000)
                if not clicked_ok:
                    blocking_overlay_diagnosis = blocking_overlay_diagnosis or click_err
                    attempts_log.append(f"step2_shopify_form_submit -> {click_err}")
                    continue
                proof = await poll_cart_state_after_click(
                    page, baseline_badge_count=baseline_badge, tracker=tracker
                )
                observed_cart_proof = proof
            attempts_log.append(
                f"step2_shopify_form_submit -> item_count={proof.item_count} ({proof.proof_source})"
            )
            if proof.has_items:
                return AddToCartOutcome(
                    success=True,
                    strategy="shopify_form_submit",
                    selector=SHOPIFY_FORM_SUBMIT_SELECTOR,
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=effective_variant_id,
                    cache_failed=cache_failed,
                    attempts_log=attempts_log,
                )
            break
        if not found_visible_form:
            attempts_log.append("step2_shopify_form_submit -> no_visible_submit")
    except PlaywrightError as exc:
        attempts_log.append(f"step2_shopify_form_submit -> error:{exc}")

    # Stage 3: Native Shopify AJAX API (`POST /cart/add.js` — skipped cleanly on headless SPAs)
    if observed_cart_proof is not None and not observed_cart_proof.cart_js_supported:
        attempts_log.append("step3_cart_add_js_api -> skipped_headless_storefront_no_cart_js")
    else:
        if effective_variant_id is None:
            _, effective_variant_id = await resolve_available_variant_on_product_page(page)
        if effective_variant_id is not None:
            _, api_status, api_detail = await _inject_cart_add_js(page, effective_variant_id)
            await page.wait_for_timeout(350)
            proof = await verify_cart_state(page)
            observed_cart_proof = proof
            if api_status in {404, 405} and not proof.cart_js_supported:
                attempts_log.append(
                    f"step3_cart_add_js_api(variant_id={effective_variant_id}) -> skipped_headless_http_{api_status}"
                )
            else:
                attempts_log.append(
                    f"step3_cart_add_js_api(variant_id={effective_variant_id}) -> {api_detail}, "
                    f"item_count={proof.item_count} ({proof.proof_source})"
                )
            if proof.has_items:
                return AddToCartOutcome(
                    success=True,
                    strategy="cart_add_js_api",
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=effective_variant_id,
                    cache_failed=cache_failed,
                    attempts_log=attempts_log,
                )
        else:
            attempts_log.append("step3_cart_add_js_api -> skipped_missing_variant_id")

    final_proof = observed_cart_proof or await verify_cart_state(page)
    if final_proof.has_items:
        return AddToCartOutcome(
            success=True,
            strategy="post_cascade_verified",
            item_count=final_proof.item_count,
            proof_source=final_proof.proof_source,
            variant_id=effective_variant_id,
            cache_failed=cache_failed,
            attempts_log=attempts_log,
        )

    if blocking_overlay_diagnosis and blocking_overlay_diagnosis.startswith("geolocation_selector_blocks_cta"):
        overlay_prefix = (
            f"Geolocation/region selector remained blocking after dismissal attempts "
            f"[{blocking_overlay_diagnosis}]. "
        )
    elif blocking_overlay_diagnosis:
        overlay_prefix = f"CTA blocked by overlay [{blocking_overlay_diagnosis}]. "
    else:
        overlay_prefix = ""
    return AddToCartOutcome(
        success=False,
        item_count=0,
        proof_source=final_proof.proof_source,
        variant_id=effective_variant_id,
        cache_failed=cache_failed,
        attempts_log=attempts_log,
        error=f"{overlay_prefix}Add-to-Cart strategies did not produce a non-empty cart ({'; '.join(attempts_log)}).",
    )


async def _derive_replay_selector(btn: Locator) -> str | None:
    testid = await btn.get_attribute("data-testid")
    if testid:
        return f'[data-testid="{testid}"]'
    btn_id = await btn.get_attribute("id")
    if btn_id:
        return f"#{btn_id}"
    return 'button[name="add"]' if (await btn.get_attribute("name")) == "add" else None
