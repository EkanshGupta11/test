"""Performance benchmarks for SC-5 (spec Section 12.2 / NFR-5).

Times scoring on real inventory subsets and on scaled synthetic workloads
approximating 10k assets / 100k findings (SC-5 full target < 5 minutes).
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


def _scale_inventory(
    assets: pd.DataFrame,
    findings: pd.DataFrame,
    target_assets: int,
    target_findings: int,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Tile existing inventory to approximate larger scale while preserving schema."""
    if assets.empty or findings.empty:
        return assets, findings

    asset_ids = assets["asset_id"].drop_duplicates().tolist()
    n_base = len(asset_ids)
    reps = max(1, (target_assets + n_base - 1) // n_base)

    a_parts = []
    id_map: dict[str, list[str]] = {aid: [] for aid in asset_ids}
    for r in range(reps):
        chunk = assets.copy()
        if r == 0:
            a_parts.append(chunk)
            for aid in asset_ids:
                id_map[aid].append(aid)
        else:
            mapping = {aid: f"{aid}_R{r}" for aid in asset_ids}
            chunk["asset_id"] = chunk["asset_id"].map(mapping)
            if "asset_name" in chunk.columns:
                chunk["asset_name"] = chunk["asset_name"].astype(str) + f" (replica {r})"
            a_parts.append(chunk)
            for aid, new_id in mapping.items():
                id_map[aid].append(new_id)
    scaled_assets = pd.concat(a_parts, ignore_index=True).head(target_assets)
    keep_ids = set(scaled_assets["asset_id"])

    f_parts = []
    fid = 0
    for r in range(reps):
        chunk = findings.copy()
        if r > 0:
            mapping = {aid: f"{aid}_R{r}" for aid in asset_ids}
            chunk["asset_id"] = chunk["asset_id"].map(mapping)
        chunk = chunk[chunk["asset_id"].isin(keep_ids)]
        if "finding_id" in chunk.columns:
            chunk = chunk.copy()
            chunk["finding_id"] = [f"FND-SCALE-{fid + i:08d}" for i in range(len(chunk))]
            fid += len(chunk)
        f_parts.append(chunk)
        if sum(len(p) for p in f_parts) >= target_findings:
            break
    scaled_findings = pd.concat(f_parts, ignore_index=True).head(target_findings)
    return scaled_assets, scaled_findings


def benchmark_scoring(
    assets_path: Path | str = Path("data/synthetic/assets.csv"),
    findings_path: Path | str = Path("data/synthetic/findings.csv"),
    enrichment_path: Path | str = Path("data/synthetic/cve_enrichment.csv"),
    sizes: tuple[int, ...] = (200, 500, 1000),
    scale_targets: tuple[tuple[int, int], ...] = ((2000, 20000), (5000, 50000), (10000, 100000)),
    include_scaled: bool = False,
) -> list[dict[str, Any]]:
    """Run full scoring pipeline; optionally include scaled SC-5 workloads."""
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
                    "mode": "subset",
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

        if include_scaled:
            for n_assets, n_findings in scale_targets:
                a, f = _scale_inventory(assets, findings, n_assets, n_findings)
                a_path = tmp_path / f"assets_scale_{n_assets}.csv"
                f_path = tmp_path / f"findings_scale_{n_findings}.csv"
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
                        "mode": "scaled",
                        "requested_assets": n_assets,
                        "actual_assets": int(a["asset_id"].nunique()),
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
    scaled = [r for r in results if r.get("mode") == "scaled"]
    payload = {
        "note": (
            "Subset timings use the native synthetic inventory. "
            "Scaled timings tile that inventory to approximate SC-5 "
            "(10k assets / 100k findings under 5 minutes, excluding feed download)."
        ),
        "results": results,
        "all_within_5_min": all(
            r.get("within_target", False) for r in results if "runtime_seconds" in r
        ),
        "sc5_full_scale_pass": all(
            r.get("within_target", False) for r in scaled if r.get("requested_assets", 0) >= 10000
        )
        if scaled
        else None,
    }
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out
