"""Export a stratified sample of ranked findings for expert review (SC-7)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd


def export_expert_sample(
    ranked_path: Path | str = Path("data/synthetic/ranked_findings.csv"),
    out_path: Path | str = Path("data/synthetic/validation/expert_review_sample.csv"),
    n: int = 50,
    seed: int = 42,
) -> pd.DataFrame:
    """Stratify by tier and IT/OT; leave blank agree/comment columns for reviewers."""
    df = pd.read_csv(ranked_path)
    parts: list[pd.DataFrame] = []
    # Aim for mix: more P1/P2, some P3/P4, both IT and OT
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
    out["expert_agrees_with_tier"] = ""  # yes / no
    out["expert_suggested_tier"] = ""
    out["expert_comment"] = ""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(out_path, index=False)
    return out
