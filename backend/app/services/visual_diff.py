"""Zero-AI-cost visual regression comparator using scikit-image SSIM, Pillow, and NumPy.

Compares a current storefront screenshot against the store's baseline screenshot locally
to quantify layout breakage, blank pages, broken CSS, or intrusive overlays without
incurring any vision-LLM API cost.
"""

from __future__ import annotations

import io
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw
from pydantic import BaseModel, Field
from skimage.measure import label, regionprops
from skimage.metrics import structural_similarity as ssim

from app.config import get_settings


class DiffBoundingBox(BaseModel):
    """Bounding box around a contiguous visually changed region."""

    x: int
    y: int
    width: int
    height: int
    area_pixels: int


class VisualDiffResult(BaseModel):
    """Structured SSIM comparison output."""

    ssim_score: float = Field(ge=0.0, le=1.0)
    threshold: float = Field(ge=0.0, le=1.0)
    is_anomaly: bool
    changed_area_ratio: float = Field(ge=0.0, le=1.0)
    baseline_size: tuple[int, int]
    current_size: tuple[int, int]
    dimensions_resized: bool = False
    changed_regions: list[DiffBoundingBox] = Field(default_factory=list)
    diff_image_bytes: bytes | None = Field(default=None, exclude=True)


def _load_rgb_image(source: bytes | Path | str) -> Image.Image:
    if isinstance(source, (Path, str)):
        with Image.open(source) as img:
            return img.convert("RGB")
    with Image.open(io.BytesIO(source)) as img:
        return img.convert("RGB")


def _compute_win_size(height: int, width: int) -> int:
    """Pick a valid odd SSIM window size <= min(height, width) and >= 3."""
    min_dim = min(height, width)
    if min_dim < 3:
        raise ValueError(f"Images must be at least 3x3 pixels for SSIM (got {width}x{height}).")
    win = min(7, min_dim)
    if win % 2 == 0:
        win -= 1
    return max(3, win)


def _extract_changed_regions(
    change_mask: np.ndarray,
    *,
    min_region_area: int = 100,
    max_regions: int = 10,
) -> list[DiffBoundingBox]:
    """Identify the largest contiguous changed regions from a boolean pixel mask."""
    labeled = label(change_mask, connectivity=2)
    props = regionprops(labeled)
    boxes: list[DiffBoundingBox] = []
    for region in props:
        if region.area < min_region_area:
            continue
        min_row, min_col, max_row, max_col = region.bbox
        boxes.append(
            DiffBoundingBox(
                x=int(min_col),
                y=int(min_row),
                width=int(max_col - min_col),
                height=int(max_row - min_row),
                area_pixels=int(region.area),
            )
        )
    boxes.sort(key=lambda b: b.area_pixels, reverse=True)
    return boxes[:max_regions]


def _render_annotated_diff(
    current_rgb: np.ndarray,
    change_mask: np.ndarray,
    regions: list[DiffBoundingBox],
) -> bytes:
    """Overlay changed pixels in translucent red and outline bounding boxes."""
    overlay = current_rgb.copy().astype(np.float32)
    red_tint = np.array([239.0, 68.0, 68.0], dtype=np.float32)
    overlay[change_mask] = overlay[change_mask] * 0.45 + red_tint * 0.55

    image = Image.fromarray(np.clip(overlay, 0, 255).astype(np.uint8), mode="RGB")
    draw = ImageDraw.Draw(image)
    for region in regions:
        x1 = region.x
        y1 = region.y
        x2 = region.x + max(1, region.width - 1)
        y2 = region.y + max(1, region.height - 1)
        draw.rectangle([x1, y1, x2, y2], outline=(220, 38, 38), width=3)

    buf = io.BytesIO()
    image.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


class VisualComparator:
    """Local SSIM comparator with dynamic-region masking and anomaly diff rendering."""

    def __init__(
        self,
        *,
        threshold: float | None = None,
        pixel_diff_cutoff: float = 0.80,
        min_region_area: int = 100,
    ) -> None:
        self._threshold = (
            threshold if threshold is not None else get_settings().ssim_anomaly_threshold
        )
        self._pixel_diff_cutoff = pixel_diff_cutoff
        self._min_region_area = min_region_area

    @property
    def threshold(self) -> float:
        return self._threshold

    def compare(
        self,
        baseline: bytes | Path | str,
        current: bytes | Path | str,
        *,
        threshold: float | None = None,
        ignore_regions: list[tuple[int, int, int, int]] | None = None,
        always_render_diff: bool = False,
    ) -> VisualDiffResult:
        """Compute SSIM between baseline and current screenshots.

        Only renders the annotated PNG diff image when an anomaly is detected
        (or `always_render_diff=True`) to minimize CPU & storage overhead.
        """
        effective_threshold = threshold if threshold is not None else self._threshold
        base_img = _load_rgb_image(baseline)
        curr_img = _load_rgb_image(current)

        baseline_size = base_img.size  # (width, height)
        current_size = curr_img.size
        dimensions_resized = False

        if curr_img.size != base_img.size:
            curr_img = curr_img.resize(base_img.size, Image.Resampling.LANCZOS)
            dimensions_resized = True

        base_arr = np.asarray(base_img, dtype=np.uint8)
        curr_arr = np.asarray(curr_img, dtype=np.uint8)

        # Optionally mask dynamic zones (e.g., announcement banners) identically on both images
        if ignore_regions:
            base_arr = base_arr.copy()
            curr_arr = curr_arr.copy()
            height, width = base_arr.shape[:2]
            for x1, y1, x2, y2 in ignore_regions:
                cx1, cx2 = max(0, min(x1, width)), max(0, min(x2, width))
                cy1, cy2 = max(0, min(y1, height)), max(0, min(y2, height))
                if cx2 > cx1 and cy2 > cy1:
                    base_arr[cy1:cy2, cx1:cx2] = 0
                    curr_arr[cy1:cy2, cx1:cx2] = 0

        height, width = base_arr.shape[:2]
        win_size = _compute_win_size(height, width)

        score, diff_map = ssim(
            base_arr,
            curr_arr,
            channel_axis=2,
            data_range=255,
            win_size=win_size,
            full=True,
        )

        # Collapse RGB local SSIM map to single per-pixel similarity map
        pixel_ssim = diff_map.mean(axis=2) if diff_map.ndim == 3 else diff_map
        change_mask = pixel_ssim < self._pixel_diff_cutoff

        clamped_score = round(float(max(0.0, min(1.0, score))), 4)
        changed_area_ratio = round(float(np.mean(change_mask)), 4)
        is_anomaly = clamped_score < effective_threshold

        regions = _extract_changed_regions(
            change_mask,
            min_region_area=self._min_region_area,
        )

        diff_bytes: bytes | None = None
        if is_anomaly or always_render_diff:
            diff_bytes = _render_annotated_diff(curr_arr, change_mask, regions)

        return VisualDiffResult(
            ssim_score=clamped_score,
            threshold=effective_threshold,
            is_anomaly=is_anomaly,
            changed_area_ratio=changed_area_ratio,
            baseline_size=baseline_size,
            current_size=current_size,
            dimensions_resized=dimensions_resized,
            changed_regions=regions,
            diff_image_bytes=diff_bytes,
        )
