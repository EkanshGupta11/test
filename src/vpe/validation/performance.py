"""Performance benchmarks for SC-5 (spec Section 12.2 / NFR-5).

Times scoring on synthetic subsets approximating 200 / 500 / 1000 assets
(limited by current inventory size of ~1000).
"""

from __future__ import annotations

import json
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pandas as pd

from vpe.scoring.model import run_scoring


def benchmark_scoring(
    assets_path: Path | str = Path("data/synthetic/assets.csv"),
    findings_path: Path | str = Path("data/synthetic/findings.csv"),
    enrichment_path: Path | str = Path("data/synthetic/cve_enrichment.csv"),
    sizes: tuple[int, ...] = (200, 500, 1000),
) -> list[dict[str, Any]]:
    """Run full scoring pipeline on asset subsets; record runtime and peak memory."""
    assets = pd.read_csv(assets_path)
    findings = pd.read_csv(findings_path)
    max_assets = int(assets["asset_id"].nunique())
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for n in sizes:
            n_use = min(n, max_assets)
            asset_ids = set(assets["asset_id"].drop_duplicates().head(n_use).tolist())
            a = assets[assets["asset_id"].isin(asset_ids)]
            f = findings[findings["asset_id"].isin(asset_ids)]
            a_path = tmp_path / f"assets_{n_use}.csv"
            f_path = tmp_path / f"findings_{n_use}.csv"
            a.to_csv(a_path, index=False)
            f.to_csv(f_path, index=False)

            tracemalloc.start()
            t0 = time.perf_counter()
            ranked = run_scoring(a_path, f_path, enrichment_path)
            elapsed = time.perf_counter() - t0
            _current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            results.append(
                {
                    "requested_assets": n,
                    "actual_assets": n_use,
                    "n_findings": len(f),
                    "n_ranked": len(ranked),
                    "runtime_seconds": round(elapsed, 4),
                    "peak_memory_mb": round(peak / (1024 * 1024), 2),
                    "sc5_target_seconds": 300,
                    "within_target": elapsed < 300,
                }
            )
    return results


def write_performance_report(
    results: list[dict[str, Any]],
    out_path: Path | str = Path("data/synthetic/validation/performance.json"),
) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "note": (
            "Timed on available synthetic inventory (~1000 assets). "
            "SC-5 full target: 10k assets / 100k findings under 5 minutes "
            "(excluding feed download)."
        ),
        "results": results,
        "all_within_5_min": all(r["within_target"] for r in results),
    }
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out
