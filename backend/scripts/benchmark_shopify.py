"""Read-only CLI benchmark runner for ScriptSentinel against real Shopify storefronts.

Runs outside API routes, invokes `StoreAuditor` + `BrowserManager` with full Anti-SSRF
and strict pre-payment stop, and emits structured JSON + Markdown reports measuring:
- Status distribution & rates (`healthy`, `incident_detected`, `bot_challenge`, `password_protected`, `error`)
- Average & p95 scan duration (ms)
- Peak process RAM usage (MB, cross-platform POSIX/Windows)
- March 1, 2027 deprecated ScriptTags counts (deduplicated apps & raw script files)

Usage:
    uv run python scripts/benchmark_shopify.py --urls https://allbirds.com https://gymshark.com \\
        --output-json benchmark.json --output-md benchmark.md
    uv run python scripts/benchmark_shopify.py --urls-file urls.txt --concurrency 2
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ctypes
import json
import math
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Ensure `backend/` is importable when invoked as `python scripts/benchmark_shopify.py`
_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.config import get_settings
from app.scanner.analyzer import deduplicate_deprecated_script_tags
from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.models import ScanStatus, StoreAuditResult, ViewportProfile
from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard

KNOWN_STATUSES: tuple[str, ...] = (
    ScanStatus.HEALTHY.value,
    ScanStatus.INCIDENT_DETECTED.value,
    ScanStatus.BOT_CHALLENGE.value,
    ScanStatus.PASSWORD_PROTECTED.value,
    ScanStatus.ERROR.value,
)


@dataclass(slots=True)
class StoreBenchmarkEntry:
    """Measured outcome of auditing a single Shopify storefront."""

    url: str
    domain: str
    status: str
    duration_ms: int
    rss_mb: float
    script_tags_2027_apps: int = 0
    script_tags_2027_files: int = 0
    broken_scripts: int = 0
    incidents_count: int = 0
    checkout_hijack_detected: bool = False
    error: str | None = None


@dataclass(slots=True)
class BenchmarkSummary:
    """Aggregated benchmark report across all tested Shopify URLs."""

    generated_at: str
    total_stores: int
    status_counts: dict[str, int]
    status_rates_pct: dict[str, float]
    avg_duration_ms: float
    p95_duration_ms: float
    peak_rss_mb: float
    total_script_tags_2027_apps: int
    total_script_tags_2027_files: int
    stores_with_script_tags_2027: int
    entries: list[StoreBenchmarkEntry] = field(default_factory=list)


def get_current_rss_mb() -> float:
    """Return current process Resident Set Size (RSS) in MiB (POSIX + Windows stdlib)."""
    if sys.platform == "win32":
        with contextlib.suppress(OSError, AttributeError):
            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi = ctypes.windll.psapi  # type: ignore[attr-defined]
            psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_ulong,
            ]
            psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                return round(counters.WorkingSetSize / (1024 * 1024), 2)
    else:
        with contextlib.suppress(ImportError, OSError, AttributeError):
            import resource

            usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            # macOS reports bytes, Linux reports KiB
            divisor = (1024 * 1024) if sys.platform == "darwin" else 1024
            return round(usage / divisor, 2)

    _, peak_bytes = tracemalloc.get_traced_memory()
    return round(peak_bytes / (1024 * 1024), 2)


def normalize_input_url(raw: str) -> str | None:
    """Normalize a raw domain or URL into an HTTPS URL; returns None for comments/empty lines."""
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith("#"):
        return None
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    return cleaned


def load_urls(
    cli_urls: Sequence[str] = (),
    urls_file: Path | None = None,
) -> list[str]:
    """Load and deduplicate Shopify URLs from CLI args and/or a line-delimited text file."""
    collected: list[str] = []
    seen: set[str] = set()

    def _push(raw: str) -> None:
        normalized = normalize_input_url(raw)
        if normalized and normalized.lower() not in seen:
            seen.add(normalized.lower())
            collected.append(normalized)

    for item in cli_urls:
        _push(item)

    if urls_file is not None:
        for line in urls_file.read_text(encoding="utf-8").splitlines():
            _push(line)

    return collected


def entry_from_audit_result(
    url: str,
    result: StoreAuditResult,
    *,
    rss_mb: float,
) -> StoreBenchmarkEntry:
    """Convert a `StoreAuditResult` into a `StoreBenchmarkEntry`."""
    deprecated_apps = deduplicate_deprecated_script_tags(result.deprecated_script_tags)
    first_step_error = next(
        (
            step.error
            for vp in result.viewport_results
            for step in vp.steps
            if step.error
        ),
        None,
    )
    return StoreBenchmarkEntry(
        url=result.store_url or url,
        domain=result.store_domain,
        status=result.status.value,
        duration_ms=max(0, int(result.duration_ms)),
        rss_mb=round(rss_mb, 2),
        script_tags_2027_apps=len(deprecated_apps),
        script_tags_2027_files=len(result.deprecated_script_tags),
        broken_scripts=len(result.broken_scripts),
        incidents_count=len(result.incidents),
        checkout_hijack_detected=bool(result.checkout_hijack_detected),
        error=first_step_error,
    )


def summarize_benchmark(entries: Sequence[StoreBenchmarkEntry]) -> BenchmarkSummary:
    """Aggregate benchmark entries into status rates, duration stats, peak RAM, and 2027 totals."""
    total = len(entries)
    counts: dict[str, int] = {status: 0 for status in KNOWN_STATUSES}
    for entry in entries:
        counts[entry.status] = counts.get(entry.status, 0) + 1

    rates: dict[str, float] = {
        status: round((count / total) * 100.0, 2) if total > 0 else 0.0
        for status, count in counts.items()
    }

    durations = sorted(entry.duration_ms for entry in entries)
    avg_duration = round(sum(durations) / total, 1) if total > 0 else 0.0
    if total == 0:
        p95_duration = 0.0
    else:
        idx = max(0, min(total - 1, math.ceil(0.95 * total) - 1))
        p95_duration = float(durations[idx])

    peak_rss = round(max((entry.rss_mb for entry in entries), default=0.0), 2)
    total_apps_2027 = sum(entry.script_tags_2027_apps for entry in entries)
    total_files_2027 = sum(entry.script_tags_2027_files for entry in entries)
    stores_with_2027 = sum(1 for entry in entries if entry.script_tags_2027_apps > 0)

    return BenchmarkSummary(
        generated_at=datetime.now(UTC).isoformat(),
        total_stores=total,
        status_counts=counts,
        status_rates_pct=rates,
        avg_duration_ms=avg_duration,
        p95_duration_ms=p95_duration,
        peak_rss_mb=peak_rss,
        total_script_tags_2027_apps=total_apps_2027,
        total_script_tags_2027_files=total_files_2027,
        stores_with_script_tags_2027=stores_with_2027,
        entries=list(entries),
    )


def render_json_report(summary: BenchmarkSummary) -> str:
    """Serialize `BenchmarkSummary` to pretty-printed JSON."""
    payload: dict[str, Any] = asdict(summary)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown_report(summary: BenchmarkSummary) -> str:
    """Render a human-readable Markdown benchmark report."""
    lines = [
        "# ScriptSentinel — Real Shopify Benchmark Report",
        "",
        f"- **Generated at**: `{summary.generated_at}`",
        f"- **Stores tested**: `{summary.total_stores}`",
        f"- **Average duration**: `{summary.avg_duration_ms:.1f} ms` (p95: `{summary.p95_duration_ms:.1f} ms`)",
        f"- **Peak RAM (RSS)**: `{summary.peak_rss_mb:.2f} MiB`",
        (
            f"- **ScriptTags 2027 detected**: `{summary.total_script_tags_2027_apps}` app(s) "
            f"(`{summary.total_script_tags_2027_files}` script file(s)) across "
            f"`{summary.stores_with_script_tags_2027}/{summary.total_stores}` store(s)"
        ),
        "",
        "## Status Breakdown",
        "",
        "| Status | Count | Rate (%) |",
        "| --- | ---: | ---: |",
    ]
    for status in KNOWN_STATUSES:
        lines.append(
            f"| `{status}` | {summary.status_counts.get(status, 0)} | "
            f"{summary.status_rates_pct.get(status, 0.0):.2f}% |"
        )

    lines.extend(
        [
            "",
            "## Per-Store Results",
            "",
            "| Domain | Status | Duration (ms) | RAM (MiB) | Tags 2027 (apps / files) | Incidents | Error |",
            "| --- | --- | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    for e in summary.entries:
        err_text = (e.error or "—").replace("|", "\\|").replace("\n", " ")[:120]
        lines.append(
            f"| `{e.domain}` | `{e.status}` | {e.duration_ms} | {e.rss_mb:.2f} | "
            f"{e.script_tags_2027_apps} / {e.script_tags_2027_files} | "
            f"{e.incidents_count} | {err_text} |"
        )
    lines.append("")
    return "\n".join(lines)


AuditCallable = Callable[[str], Awaitable[StoreAuditResult]]


async def run_benchmark(
    urls: Sequence[str],
    *,
    audit_fn: AuditCallable | None = None,
    concurrency: int = 1,
    viewports: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
    require_consensus: bool = True,
) -> BenchmarkSummary:
    """Execute the read-only benchmark over `urls` and return `BenchmarkSummary`."""
    tracemalloc.start()
    bounded_concurrency = max(1, min(concurrency, 3))
    semaphore = asyncio.Semaphore(bounded_concurrency)

    browser_manager: BrowserManager | None = None
    temp_dir: tempfile.TemporaryDirectory[str] | None = None

    try:
        if audit_fn is None:
            settings = get_settings()
            temp_dir = tempfile.TemporaryDirectory(prefix="ss_bench_")
            artifacts_root = Path(temp_dir.name)
            browser_manager = BrowserManager(
                headless=True,
                recycle_after_runs=settings.browser_recycle_after_runs,
                max_concurrent_contexts=bounded_concurrency,
            )
            auditor = StoreAuditor(
                settings=settings,
                browser_manager=browser_manager,
                ssrf_guard=SSRFGuard(dns_timeout_seconds=settings.ssrf_dns_timeout_seconds),
            )

            async def _real_audit(target_url: str) -> StoreAuditResult:
                return await auditor.audit_store(
                    target_url,
                    viewports=viewports,
                    require_consensus=require_consensus,
                    keep_video_always=False,
                    artifacts_root=artifacts_root,
                )

            runner: AuditCallable = _real_audit
        else:
            runner = audit_fn

        async def _scan_one(target_url: str) -> StoreBenchmarkEntry:
            async with semaphore:
                t0 = time.perf_counter()
                try:
                    result = await runner(target_url)
                    rss = get_current_rss_mb()
                    return entry_from_audit_result(target_url, result, rss_mb=rss)
                except SSRFBlockedError as exc:
                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    return StoreBenchmarkEntry(
                        url=target_url,
                        domain=target_url.split("://", 1)[-1].split("/", 1)[0],
                        status=ScanStatus.ERROR.value,
                        duration_ms=elapsed_ms,
                        rss_mb=get_current_rss_mb(),
                        error=f"ssrf_blocked:{exc.reason}",
                    )
                except Exception as exc:  # noqa: BLE001 — benchmark must record per-store failure and continue
                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    return StoreBenchmarkEntry(
                        url=target_url,
                        domain=target_url.split("://", 1)[-1].split("/", 1)[0],
                        status=ScanStatus.ERROR.value,
                        duration_ms=elapsed_ms,
                        rss_mb=get_current_rss_mb(),
                        error=f"{type(exc).__name__}: {exc}",
                    )

        entries = list(await asyncio.gather(*(_scan_one(u) for u in urls)))
        return summarize_benchmark(entries)
    finally:
        if browser_manager is not None:
            await browser_manager.close()
        if temp_dir is not None:
            temp_dir.cleanup()
        if tracemalloc.is_tracing():
            tracemalloc.stop()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only ScriptSentinel Shopify benchmark runner (JSON + Markdown reports)."
    )
    parser.add_argument(
        "--urls",
        nargs="*",
        default=[],
        help="List of Shopify store URLs or domains to benchmark.",
    )
    parser.add_argument(
        "--urls-file",
        type=Path,
        default=None,
        help="Path to a newline-delimited file of Shopify URLs (comments starting with # ignored).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=1,
        help="Max concurrent audits (1-3, default 1 for CX33 RAM safety).",
    )
    parser.add_argument(
        "--mobile-only",
        action="store_true",
        help="Run only the mobile (390x844) viewport for faster sampling.",
    )
    parser.add_argument(
        "--no-consensus",
        action="store_true",
        help="Disable double-context consensus re-test during benchmark.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional output path for the JSON benchmark report.",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=None,
        help="Optional output path for the Markdown benchmark report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    urls = load_urls(cli_urls=args.urls, urls_file=args.urls_file)
    if not urls:
        print("Error: provide at least one Shopify URL via --urls or --urls-file.", file=sys.stderr)
        return 2

    viewports: tuple[ViewportProfile, ...] = (
        (ViewportProfile.MOBILE,)
        if args.mobile_only
        else (ViewportProfile.MOBILE, ViewportProfile.DESKTOP)
    )

    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

    summary = asyncio.run(
        run_benchmark(
            urls,
            concurrency=args.concurrency,
            viewports=viewports,
            require_consensus=not args.no_consensus,
        )
    )

    json_text = render_json_report(summary)
    md_text = render_markdown_report(summary)

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json_text, encoding="utf-8")
    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md_text, encoding="utf-8")

    print(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
