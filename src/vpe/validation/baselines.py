"""Baseline ranking methods B1–B3 for comparison against the engine (B4).

Spec Section 12.1 / Execution Plan Week 4–5, 8.
"""

from __future__ import annotations

from typing import Any

import pandas as pd


def _ensure_numeric(series: pd.Series, default: float = 0.0) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(default)


def baseline_b1_cvss(df: pd.DataFrame) -> pd.DataFrame:
    """B1: Rank by CVSS base score only. Urgent = CVSS >= 7.0."""
    out = df.copy()
    out["baseline"] = "B1_CVSS"
    out["b_score"] = _ensure_numeric(out.get("cvss_score", pd.Series(dtype=float)))
    out["b_urgent"] = out["b_score"] >= 7.0
    out["b_tier"] = out["b_score"].apply(
        lambda s: "P1" if s >= 9.0 else ("P2" if s >= 7.0 else ("P3" if s >= 4.0 else "P4"))
    )
    out = out.sort_values(
        ["b_score", "kev", "epss_score", "cve_id"],
        ascending=[False, False, False, True],
        na_position="last",
    ).reset_index(drop=True)
    out["b_rank"] = range(1, len(out) + 1)
    return out


def baseline_b2_epss(df: pd.DataFrame) -> pd.DataFrame:
    """B2: Rank by EPSS only. Urgent = EPSS >= 0.1 (configurable heuristic)."""
    out = df.copy()
    out["baseline"] = "B2_EPSS"
    out["b_score"] = _ensure_numeric(out.get("epss_score", pd.Series(dtype=float)))
    out["b_urgent"] = out["b_score"] >= 0.1
    out["b_tier"] = out["b_score"].apply(
        lambda s: "P1" if s >= 0.5 else ("P2" if s >= 0.1 else ("P3" if s >= 0.01 else "P4"))
    )
    out = out.sort_values(
        ["b_score", "kev", "cvss_score", "cve_id"],
        ascending=[False, False, False, True],
        na_position="last",
    ).reset_index(drop=True)
    out["b_rank"] = range(1, len(out) + 1)
    return out


def baseline_b3_cvss_kev(df: pd.DataFrame) -> pd.DataFrame:
    """B3: CVSS plus KEV boost (common simple rule).

    Score = CVSS + 3.0 if KEV else CVSS. Urgent = KEV or CVSS >= 7.0.
    """
    out = df.copy()
    out["baseline"] = "B3_CVSS_KEV"
    cvss = _ensure_numeric(out.get("cvss_score", pd.Series(dtype=float)))
    kev = out.get("kev", pd.Series(False, index=out.index)).fillna(False).astype(bool)
    out["b_score"] = cvss + kev.astype(float) * 3.0
    out["b_urgent"] = kev | (cvss >= 7.0)
    out["b_tier"] = out.apply(
        lambda r: (
            "P1"
            if bool(r.get("kev"))
            and (r.get("internet_exposed") or float(r.get("criticality") or 0) >= 4)
            else (
                "P1"
                if float(r["b_score"]) >= 10.0
                else (
                    "P2"
                    if float(r["b_score"]) >= 7.0 or bool(r.get("kev"))
                    else ("P3" if float(r["b_score"]) >= 4.0 else "P4")
                )
            )
        ),
        axis=1,
    )
    out = out.sort_values(
        ["b_score", "kev", "epss_score", "cve_id"],
        ascending=[False, False, False, True],
        na_position="last",
    ).reset_index(drop=True)
    out["b_rank"] = range(1, len(out) + 1)
    return out


def engine_view(df: pd.DataFrame) -> pd.DataFrame:
    """B4: Engine output already has score/tier/rank. Mark urgent as P1|P2."""
    out = df.copy()
    out["baseline"] = "B4_Engine"
    out["b_score"] = _ensure_numeric(out.get("score", pd.Series(dtype=float)))
    tier = out.get("tier", pd.Series(dtype=str)).fillna("P4").astype(str)
    out["b_tier"] = tier
    out["b_urgent"] = tier.isin(["P1", "P2"])
    if "rank" in out.columns:
        out["b_rank"] = out["rank"]
    else:
        out = out.sort_values(
            ["b_score", "kev", "epss_score", "cve_id"],
            ascending=[False, False, False, True],
            na_position="last",
        ).reset_index(drop=True)
        out["b_rank"] = range(1, len(out) + 1)
    return out


def run_all_baselines(ranked_df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Return dict of baseline name -> annotated dataframe."""
    return {
        "B1": baseline_b1_cvss(ranked_df),
        "B2": baseline_b2_epss(ranked_df),
        "B3": baseline_b3_cvss_kev(ranked_df),
        "B4": engine_view(ranked_df),
    }


def tier_counts(baselines: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Comparison table of tier counts across baselines."""
    rows = []
    for name, df in baselines.items():
        counts = df["b_tier"].value_counts().to_dict()
        urgent = int(df["b_urgent"].sum())
        rows.append(
            {
                "baseline": name,
                "P1": int(counts.get("P1", 0)),
                "P2": int(counts.get("P2", 0)),
                "P3": int(counts.get("P3", 0)),
                "P4": int(counts.get("P4", 0)),
                "urgent": urgent,
                "total": len(df),
            }
        )
    return pd.DataFrame(rows)


def compare_urgent(baselines: dict[str, pd.DataFrame]) -> dict[str, Any]:
    """Workload reduction of engine vs B1 (SC-1)."""
    b1_urgent = int(baselines["B1"]["b_urgent"].sum())
    eng_urgent = int(baselines["B4"]["b_urgent"].sum())
    reduction = 1.0 - (eng_urgent / b1_urgent) if b1_urgent else 0.0
    return {
        "b1_urgent": b1_urgent,
        "engine_urgent": eng_urgent,
        "workload_reduction": reduction,
        "workload_reduction_pct": round(100.0 * reduction, 2),
        "sc1_target_pct": 70.0,
        "sc1_pass": reduction >= 0.70,
    }
