"""FastAPI application exposing rankings, explanations, and controls (FR-5.4)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from vpe.controls.recommender import recommend_controls, remediation_path
from vpe.controls.residual import residual_for_recommendation
from vpe.reports.summary import cvss_only_baseline_urgent, executive_summary
from vpe.scoring.components import load_scoring_config
from vpe.scoring.model import run_scoring, score_one

app = FastAPI(
    title="Vulnerability Prioritisation Engine API",
    version="1.0.0",
    description="Risk-based ranking for IT and OT CII assets",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DATA_DIR = Path("data/synthetic")
DEFAULT_ASSETS = DATA_DIR / "assets.csv"
DEFAULT_FINDINGS = DATA_DIR / "findings.csv"
DEFAULT_ENRICH = DATA_DIR / "cve_enrichment.csv"
DEFAULT_RANKED = DATA_DIR / "ranked_findings.csv"


@lru_cache(maxsize=1)
def _load_ranked() -> pd.DataFrame:
    if DEFAULT_RANKED.exists():
        df = pd.read_csv(DEFAULT_RANKED)
        return df
    # compute on the fly
    ranked = run_scoring(DEFAULT_ASSETS, DEFAULT_FINDINGS, DEFAULT_ENRICH)
    return ranked


def _parse_json_col(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str) and val.startswith(("{", "[")):
        try:
            return json.loads(val)
        except Exception:
            return val
    return val


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/rankings")
def rankings(
    tier: str | None = None,
    asset_class: str | None = None,
    limit: int = Query(100, ge=1, le=5000),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    df = _load_ranked()
    if tier:
        df = df[df["tier"] == tier.upper()]
    if asset_class:
        df = df[df["asset_class"].str.upper() == asset_class.upper()]
    total = len(df)
    page = df.iloc[offset : offset + limit]
    records = json.loads(page.to_json(orient="records"))
    return {"total": total, "offset": offset, "limit": limit, "items": records}


@app.get("/summary")
def summary() -> dict[str, Any]:
    df = _load_ranked()
    cvss_urgent = cvss_only_baseline_urgent(df)
    return executive_summary(df, cvss_only_urgent=cvss_urgent)


@app.get("/assets/{asset_id}")
def asset_detail(asset_id: str) -> dict[str, Any]:
    df = _load_ranked()
    sub = df[df["asset_id"] == asset_id]
    if sub.empty:
        # try raw assets
        assets = pd.read_csv(DEFAULT_ASSETS)
        row = assets[assets["asset_id"] == asset_id]
        if row.empty:
            raise HTTPException(404, f"Asset {asset_id} not found")
        return {"asset": json.loads(row.iloc[0].to_json()), "findings": []}
    return {
        "asset_id": asset_id,
        "finding_count": len(sub),
        "max_score": float(sub["score"].max()),
        "findings": json.loads(sub.to_json(orient="records")),
    }


@app.get("/cves/{cve_id}")
def cve_detail(cve_id: str) -> dict[str, Any]:
    df = _load_ranked()
    sub = df[df["cve_id"] == cve_id]
    if sub.empty:
        raise HTTPException(404, f"CVE {cve_id} not found in ranked set")
    return {
        "cve_id": cve_id,
        "asset_count": int(sub["asset_id"].nunique()),
        "max_score": float(sub["score"].max()),
        "findings": json.loads(sub.to_json(orient="records")),
    }


@app.get("/findings/{finding_id}/explanation")
def finding_explanation(finding_id: str) -> dict[str, Any]:
    df = _load_ranked()
    sub = df[df["finding_id"] == finding_id]
    if sub.empty:
        raise HTTPException(404, f"Finding {finding_id} not found")
    row = sub.iloc[0].to_dict()
    expl = _parse_json_col(row.get("explanation"))
    return {
        "finding_id": finding_id,
        "score": row.get("score"),
        "tier": row.get("tier"),
        "explanation": expl,
        "flags": _parse_json_col(row.get("flags")),
        "fired_overrides": _parse_json_col(row.get("fired_overrides")),
    }


@app.get("/findings/{finding_id}/controls")
def finding_controls(finding_id: str) -> dict[str, Any]:
    df = _load_ranked()
    sub = df[df["finding_id"] == finding_id]
    if sub.empty:
        raise HTTPException(404, f"Finding {finding_id} not found")
    row = sub.iloc[0].to_dict()
    asset = {
        "asset_type": row.get("asset_type"),
        "asset_class": row.get("asset_class"),
        "patchable": row.get("patchable"),
        "patching_feasible": row.get("patching_feasible"),
        "safety_impact": row.get("safety_impact"),
    }
    finding = {
        "cve_id": row.get("cve_id"),
        "attack_vector": "NETWORK",
        "kev": row.get("kev"),
    }
    existing = _parse_json_col(row.get("existing_controls")) or []
    path = remediation_path(asset, str(row.get("tier") or "P4"))
    recs = recommend_controls(finding, asset, existing_controls=existing)
    residuals = []
    for c in recs:
        residuals.append({**c, "residual": residual_for_recommendation(row, c)})
    safety_caution = None
    if row.get("safety_impact"):
        safety_caution = (
            "Safety-impacting OT asset: test any control in a non-production or staged "
            "environment and obtain asset-owner approval before implementation."
        )
    return {
        "finding_id": finding_id,
        "remediation_path": path,
        "recommendations": residuals,
        "safety_caution": safety_caution,
    }


@app.post("/what-if/score")
def what_if_score(payload: dict[str, Any]) -> dict[str, Any]:
    """Score a single finding+asset with optional weight overrides."""
    finding = payload.get("finding") or {}
    asset = payload.get("asset") or {}
    weight_overrides = payload.get("weights")
    cfg = load_scoring_config()
    if weight_overrides:
        cfg = dict(cfg)
        cfg["weights"] = {**(cfg.get("weights") or {}), **weight_overrides}
    return score_one(finding, asset, cfg)


def create_app() -> FastAPI:
    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("vpe.api.main:app", host="0.0.0.0", port=8000, reload=False)
