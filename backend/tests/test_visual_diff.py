"""Unit tests for the local scikit-image SSIM visual regression comparator."""

from __future__ import annotations

import io

from PIL import Image, ImageDraw

from app.services.visual_diff import VisualComparator


def _png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_storefront_mockup(
    *,
    size: tuple[int, int] = (320, 480),
    broken_overlay: bool = False,
    banner_color: tuple[int, int, int] = (30, 64, 175),
) -> bytes:
    img = Image.new("RGB", size, (250, 250, 252))
    draw = ImageDraw.Draw(img)
    # Top announcement banner
    draw.rectangle([0, 0, size[0], 36], fill=banner_color)
    # Product card
    draw.rectangle([24, 64, size[0] - 24, 280], fill=(226, 232, 240), outline=(148, 163, 184))
    # CTA button ("Add to Cart")
    draw.rectangle([24, 310, size[0] - 24, 360], fill=(15, 23, 42))

    if broken_overlay:
        # Simulate broken CSS / massive intrusive modal obscuring storefront
        draw.rectangle([10, 50, size[0] - 10, size[1] - 20], fill=(220, 38, 38))
        draw.rectangle([40, 120, size[0] - 40, 240], fill=(255, 255, 255))

    return _png_bytes(img)


def test_identical_images_return_perfect_ssim_and_skip_diff_rendering() -> None:
    baseline = _make_storefront_mockup()
    comparator = VisualComparator(threshold=0.92)

    result = comparator.compare(baseline, baseline)
    assert result.ssim_score == 1.0
    assert result.is_anomaly is False
    assert result.changed_area_ratio == 0.0
    assert result.dimensions_resized is False
    assert result.diff_image_bytes is None


def test_major_visual_breakage_triggers_anomaly_and_annotated_diff_png() -> None:
    baseline = _make_storefront_mockup(broken_overlay=False)
    broken = _make_storefront_mockup(broken_overlay=True)
    comparator = VisualComparator(threshold=0.92)

    result = comparator.compare(baseline, broken)
    assert result.ssim_score < 0.92
    assert result.is_anomaly is True
    assert result.changed_area_ratio > 0.25
    assert len(result.changed_regions) >= 1
    assert result.diff_image_bytes is not None

    # Ensure generated diff image is a valid PNG of matching dimensions
    with Image.open(io.BytesIO(result.diff_image_bytes)) as diff_img:
        assert diff_img.format == "PNG"
        assert diff_img.size == (320, 480)


def test_mismatched_dimensions_are_resized_cleanly() -> None:
    baseline = _make_storefront_mockup(size=(300, 400))
    current = _make_storefront_mockup(size=(360, 480))
    comparator = VisualComparator(threshold=0.92)

    result = comparator.compare(baseline, current)
    assert result.dimensions_resized is True
    assert result.baseline_size == (300, 400)
    assert result.current_size == (360, 480)
    assert 0.0 <= result.ssim_score <= 1.0


def test_ignore_regions_masks_dynamic_announcement_bar() -> None:
    baseline = _make_storefront_mockup(banner_color=(30, 64, 175))
    changed_banner = _make_storefront_mockup(banner_color=(234, 88, 12))
    comparator = VisualComparator(threshold=0.98)

    # Without masking, banner color change lowers SSIM slightly
    unmasked = comparator.compare(baseline, changed_banner)
    assert unmasked.ssim_score < 1.0

    # Masking the top 40px announcement bar yields exact 1.0 similarity
    masked = comparator.compare(baseline, changed_banner, ignore_regions=[(0, 0, 320, 40)])
    assert masked.ssim_score == 1.0
    assert masked.is_anomaly is False
