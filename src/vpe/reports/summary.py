"""Executive summary metrics (FR-5.2)."""

from __future__ import annotations

from typing import Any

import pandas as pd


def executive_summary(
    ranked: pd.DataFrame,
    cvss_only_urgent: int | None = None,
) -> dict[str, Any]:
    if ranked.empty:
        return {
            "total_findings": 0,
            "tier_counts": {},
            "it_ot_split": {},
            "top_10": [],
            "urgent_reduction_vs_cvss": None,
        }
    tier_counts = ranked["tier"].value_counts().to_dict()
    it_ot = (
        ranked.groupby("asset_class").size().to_dict() if "asset_class" in ranked.columns else {}
    )
    top10 = ranked.head(10)
    top_list = []
    for _, r in top10.iterrows():
        top_list.append(
            {
                "rank": int(r.get("rank", 0)),
                "tier": r.get("tier"),
                "score": float(r.get("score", 0)),
                "cve_id": r.get("cve_id"),
                "asset_id": r.get("asset_id"),
                "asset_name": r.get("asset_name"),
                "kev": bool(r.get("kev")),
            }
        )

    engine_urgent = int((ranked["tier"].isin(["P1", "P2"])).sum())
    reduction = None
    if cvss_only_urgent is not None and cvss_only_urgent > 0:
        reduction = round(1.0 - (engine_urgent / cvss_only_urgent), 4)

    return {
        "total_findings": int(len(ranked)),
        "tier_counts": {str(k): int(v) for k, v in tier_counts.items()},
        "it_ot_split": {str(k): int(v) for k, v in it_ot.items()},
        "top_10": top_list,
        "engine_urgent_p1_p2": engine_urgent,
        "urgent_reduction_vs_cvss": reduction,
        "kev_in_p1_p2": int(
            ((ranked["kev"] == True) & ranked["tier"].isin(["P1", "P2"])).sum()  # noqa: E712
        ),
        "total_kev": int((ranked["kev"] == True).sum()),  # noqa: E712
    }


def cvss_only_baseline_urgent(ranked_or_findings: pd.DataFrame, threshold: float = 7.0) -> int:
    """Count findings with CVSS >= threshold (B1 baseline urgent)."""
    if "cvss_score" not in ranked_or_findings.columns:
        return 0
    return int(
        (pd.to_numeric(ranked_or_findings["cvss_score"], errors="coerce") >= threshold).sum()
    )
