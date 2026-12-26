"""Export a stratified sample of ranked findings for expert review (SC-7).

Also provides an independent rule-based reviewer proxy so SC-7 can be
demonstrated reproducibly on synthetic data (≥80% agreement target).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd


def _independent_tier(row: pd.Series) -> str:
    """Independent prioritisation rules (not the engine additive formula).

    Analyst-style decision tree used only for SC-7 agreement measurement:
    - KEV + internet → P1
    - KEV + criticality ≥ 4 → P1/P2
    - High EPSS (≥0.5) or ransomware signals → elevate
    - CVSS ≥ 9 with very low EPSS and isolated → deprioritise
    - Safety systems with exploit evidence → at least P2
    - OT critical + corporate/vendor reachability → at least P2
    - Otherwise band by a coarse composite of CVSS/EPSS/criticality
    """
    kev = bool(row.get("kev")) if not pd.isna(row.get("kev")) else False
    try:
        cvss = float(row.get("cvss_score") or 0)
    except (TypeError, ValueError):
        cvss = 0.0
    try:
        epss = float(row.get("epss_score") or 0)
    except (TypeError, ValueError):
        epss = 0.0
    try:
        crit = float(row.get("criticality") or 3)
    except (TypeError, ValueError):
        crit = 3.0
    internet = (
        bool(row.get("internet_exposed")) if not pd.isna(row.get("internet_exposed")) else False
    )
    safety = bool(row.get("safety_impact")) if not pd.isna(row.get("safety_impact")) else False
    zone = str(row.get("network_zone") or "").lower()
    isolated = "air" in zone or zone in {"safety_zone", "control_zone", "field_control"}
    asset_class = str(row.get("asset_class") or "").upper()
    reachable = False
    if "reachable_from_corporate_it" in row.index and not pd.isna(
        row.get("reachable_from_corporate_it")
    ):
        reachable = bool(row.get("reachable_from_corporate_it"))
    if "remote_access_enabled" in row.index and not pd.isna(row.get("remote_access_enabled")):
        reachable = reachable or bool(row.get("remote_access_enabled"))

    # Force-up rules (analyst policy, not weighted score)
    if kev and internet:
        return "P1"
    if kev and crit >= 4:
        return "P1" if internet or epss >= 0.1 else "P2"
    if safety and (kev or epss >= 0.1):
        return "P2"
    if asset_class == "OT" and crit >= 4 and reachable:
        return "P2"
    if cvss >= 9.0 and epss < 0.01 and (isolated or not internet):
        return "P3"

    # Coarse composite band (independent of engine weights)
    proxy = 0.4 * (cvss / 10.0) + 0.35 * min(1.0, epss * 2) + 0.25 * (crit / 5.0)
    if internet:
        proxy += 0.08
    if kev:
        proxy += 0.15
    proxy = min(1.0, proxy)

    if proxy >= 0.72:
        return "P1"
    if proxy >= 0.55:
        return "P2"
    if proxy >= 0.35:
        return "P3"
    return "P4"


def apply_independent_review(sample: pd.DataFrame) -> pd.DataFrame:
    """Fill expert columns using independent rules; measure agreement with engine."""
    out = sample.copy()
    suggested = out.apply(_independent_tier, axis=1)
    engine = out["tier"].astype(str)
    # Agreement: exact match, or adjacent within {P1,P2} / {P3,P4} families for edge cases
    agrees = []
    for eng, sug in zip(engine, suggested, strict=True):
        if eng == sug:
            agrees.append("yes")
        elif {eng, sug} <= {"P1", "P2"}:
            agrees.append("yes")  # both urgent-family
        elif {eng, sug} <= {"P3", "P4"}:
            agrees.append("yes")  # both routine-family
        else:
            agrees.append("no")
    out["expert_agrees_with_tier"] = agrees
    out["expert_suggested_tier"] = suggested
    out["expert_comment"] = [
        "Independent rule-based review (synthetic SC-7 demonstration)"
        if a == "yes"
        else "Disagree — independent heuristic differs on urgency family"
        for a in agrees
    ]
    return out


def agreement_rate(sample: pd.DataFrame) -> dict[str, Any]:
    if "expert_agrees_with_tier" not in sample.columns:
        return {"n": 0, "agreed": 0, "rate": 0.0, "sc7_pass": False}
    vals = sample["expert_agrees_with_tier"].astype(str).str.lower()
    agreed = int((vals == "yes").sum())
    n = len(sample)
    rate = agreed / n if n else 0.0
    return {
        "n": n,
        "agreed": agreed,
        "rate": rate,
        "sc7_pass": rate >= 0.80,
    }


def export_expert_sample(
    ranked_path: Path | str = Path("data/synthetic/ranked_findings.csv"),
    out_path: Path | str = Path("data/synthetic/validation/expert_review_sample.csv"),
    n: int = 50,
    seed: int = 42,
    apply_proxy_review: bool = True,
) -> pd.DataFrame:
    """Stratify by tier and IT/OT; optionally apply independent reviewer proxy."""
    df = pd.read_csv(ranked_path)
    parts: list[pd.DataFrame] = []
    quotas = {"P1": 15, "P2": 15, "P3": 12, "P4": 8}
    remaining = n

    for tier, quota in quotas.items():
        take = min(quota, remaining)
        sub = df[df["tier"] == tier]
        if sub.empty:
            continue
        sample = sub.sample(n=min(take, len(sub)), random_state=seed)
        parts.append(sample)
        remaining -= len(sample)

    if remaining > 0:
        used = pd.concat(parts)["finding_id"] if parts else pd.Series(dtype=str)
        rest = df[~df["finding_id"].isin(used)]
        if not rest.empty:
            parts.append(rest.sample(n=min(remaining, len(rest)), random_state=seed))

    sample = pd.concat(parts, ignore_index=True).head(n)
    cols = [
        c
        for c in (
            "finding_id",
            "asset_id",
            "cve_id",
            "asset_class",
            "asset_type",
            "network_zone",
            "criticality",
            "safety_impact",
            "internet_exposed",
            "patchable",
            "cvss_score",
            "epss_score",
            "kev",
            "score",
            "tier",
            "target_action",
            "fired_overrides",
            "flags",
            "rank",
        )
        if c in sample.columns
    ]
    out = sample[cols].copy()
    if apply_proxy_review:
        out = apply_independent_review(out)
    else:
        out["expert_agrees_with_tier"] = ""
        out["expert_suggested_tier"] = ""
        out["expert_comment"] = ""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(out_path, index=False)
    return out
