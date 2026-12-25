"""Export ranked list as CSV, JSON, HTML (FR-5.3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from vpe.reports.summary import executive_summary


def _serialise_cell(v: Any) -> Any:
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    return v


def export_csv(ranked: pd.DataFrame, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    out = ranked.copy()
    for col in out.columns:
        if out[col].dtype == object:
            out[col] = out[col].apply(lambda x: json.dumps(x) if isinstance(x, (dict, list)) else x)
    out.to_csv(path, index=False)
    return path


def export_json(ranked: pd.DataFrame, path: str | Path, summary: dict | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    records = ranked.to_dict(orient="records")
    # ensure JSON-serialisable
    clean = json.loads(json.dumps(records, default=str))
    payload = {"summary": summary or executive_summary(ranked), "findings": clean}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def export_html(ranked: pd.DataFrame, path: str | Path, summary: dict | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    summary = summary or executive_summary(ranked)
    cols = [
        c
        for c in [
            "rank",
            "tier",
            "score",
            "cve_id",
            "asset_id",
            "asset_name",
            "asset_class",
            "kev",
            "cvss_score",
            "epss_score",
            "target_action",
        ]
        if c in ranked.columns
    ]
    table = ranked[cols].head(200).to_html(index=False, classes="table")
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>VPE Ranked Findings</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; }}
.table {{ border-collapse: collapse; width: 100%; font-size: 0.9rem; }}
.table th, .table td {{ border: 1px solid #ccc; padding: 4px 8px; }}
.table th {{ background: #1a365d; color: #fff; }}
.kpi {{ display: inline-block; margin: 0.5rem 1rem 0.5rem 0; padding: 0.75rem 1rem;
        background: #edf2f7; border-radius: 8px; }}
</style></head><body>
<h1>Risk-Based Vulnerability Prioritisation</h1>
<h2>Executive Summary</h2>
<div class="kpi"><strong>Total findings</strong><br>{summary.get("total_findings")}</div>
<div class="kpi"><strong>Tier counts</strong><br>{summary.get("tier_counts")}</div>
<div class="kpi"><strong>IT / OT</strong><br>{summary.get("it_ot_split")}</div>
<div class="kpi"><strong>Urgent (P1+P2)</strong><br>{summary.get("engine_urgent_p1_p2")}</div>
<h2>Ranked Findings (top 200)</h2>
{table}
</body></html>"""
    path.write_text(html, encoding="utf-8")
    return path
