"""Streamlit dashboard (FR-5.1, FR-5.2, FR-5.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

from vpe.controls.recommender import recommend_controls, remediation_path
from vpe.controls.residual import residual_for_recommendation
from vpe.reports.summary import cvss_only_baseline_urgent, executive_summary
from vpe.scoring.model import run_scoring

DATA_DIR = Path("data/synthetic")
RANKED_PATH = DATA_DIR / "ranked_findings.csv"


@st.cache_data(show_spinner="Loading ranked findings…")
def load_ranked() -> pd.DataFrame:
    if RANKED_PATH.exists():
        return pd.read_csv(RANKED_PATH)
    return run_scoring(
        DATA_DIR / "assets.csv",
        DATA_DIR / "findings.csv",
        DATA_DIR / "cve_enrichment.csv",
    )


def _parse(val):
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str) and val.startswith(("{", "[")):
        try:
            return json.loads(val)
        except Exception:
            return val
    return val


def main() -> None:
    st.set_page_config(page_title="VPE Dashboard", layout="wide")
    st.title("Risk-Based Vulnerability Prioritisation Engine")
    st.caption("CII IT & OT — CVSS · EPSS · KEV · Criticality · Exposure")

    ranked = load_ranked()
    if ranked.empty:
        st.error("No ranked findings. Run `make score` first.")
        return

    cvss_urgent = cvss_only_baseline_urgent(ranked)
    summary = executive_summary(ranked, cvss_only_urgent=cvss_urgent)

    page = st.sidebar.radio(
        "View",
        [
            "Executive summary",
            "Ranked list",
            "Finding detail",
            "Asset view",
            "Control plan",
            "What-if",
        ],
    )

    if page == "Executive summary":
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total findings", summary["total_findings"])
        c2.metric("Urgent (P1+P2)", summary["engine_urgent_p1_p2"])
        c3.metric("KEV in P1/P2", summary["kev_in_p1_p2"])
        red = summary.get("urgent_reduction_vs_cvss")
        c4.metric(
            "Workload reduction vs CVSS≥7",
            f"{red * 100:.0f}%" if red is not None else "n/a",
        )
        st.subheader("Tier counts")
        st.bar_chart(pd.Series(summary["tier_counts"]))
        st.subheader("IT vs OT")
        st.write(summary["it_ot_split"])
        st.subheader("Top 10 risks")
        st.dataframe(pd.DataFrame(summary["top_10"]), use_container_width=True)

    elif page == "Ranked list":
        tiers = st.multiselect("Tier filter", ["P1", "P2", "P3", "P4"], default=["P1", "P2"])
        classes = st.multiselect("Asset class", ["IT", "OT"], default=["IT", "OT"])
        df = ranked.copy()
        if tiers:
            df = df[df["tier"].isin(tiers)]
        if classes:
            df = df[df["asset_class"].isin(classes)]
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
                "network_zone",
                "target_action",
            ]
            if c in df.columns
        ]
        st.dataframe(df[cols].head(500), use_container_width=True, height=500)

    elif page == "Finding detail":
        ids = ranked["finding_id"].astype(str).tolist()
        fid = st.selectbox("Finding ID", ids[:500])
        row = ranked[ranked["finding_id"].astype(str) == fid].iloc[0]
        st.write(f"**Score:** {row['score']}  |  **Tier:** {row['tier']}")
        expl = _parse(row.get("explanation"))
        if isinstance(expl, dict):
            st.subheader("Score breakdown")
            comps = expl.get("components") or {}
            st.json(comps)
            st.write("Fired overrides:", expl.get("fired_overrides"))
            st.write("Flags:", expl.get("flags"))
        else:
            st.write(expl)

    elif page == "Asset view":
        assets = ranked["asset_id"].unique().tolist()
        aid = st.selectbox("Asset ID", assets[:300])
        sub = ranked[ranked["asset_id"] == aid].sort_values("score", ascending=False)
        st.write(f"**{len(sub)} findings** — max score {sub['score'].max():.2f}")
        st.dataframe(
            sub[
                [
                    c
                    for c in ["rank", "tier", "score", "cve_id", "kev", "cvss_score", "epss_score"]
                    if c in sub.columns
                ]
            ],
            use_container_width=True,
        )

    elif page == "Control plan":
        # Prefer OT / unpatchable
        candidates = ranked[
            ranked["patchable"].fillna("").astype(str).str.contains("No|outage|vendor", case=False)
            | (ranked["asset_class"] == "OT")
        ]
        if candidates.empty:
            candidates = ranked.head(50)
        fid = st.selectbox(
            "Finding (prefer unpatchable / OT)", candidates["finding_id"].astype(str).tolist()[:200]
        )
        row = ranked[ranked["finding_id"].astype(str) == fid].iloc[0].to_dict()
        asset = {
            "asset_type": row.get("asset_type"),
            "asset_class": row.get("asset_class"),
            "patchable": row.get("patchable"),
            "patching_feasible": row.get("patching_feasible"),
            "safety_impact": row.get("safety_impact"),
        }
        path = remediation_path(asset, str(row.get("tier")))
        st.info(f"Remediation path: **{path}**")
        existing = _parse(row.get("existing_controls")) or []
        recs = recommend_controls(
            {"cve_id": row.get("cve_id"), "attack_vector": "NETWORK", "kev": row.get("kev")},
            asset,
            existing_controls=existing,
        )
        for c in recs:
            residual = residual_for_recommendation(row, c)
            with st.expander(f"{c['id']} — {c['name']} (value {c['value_score']})"):
                st.write(c["description"])
                st.write(f"**Why:** {c['why']}")
                st.write(f"**Owner:** {c['owner_role']}")
                st.write(f"**Cautions:** {c['cautions']}")
                st.write(f"**Framework:** {', '.join(c.get('framework_refs') or [])}")
                st.write(
                    f"**Residual score:** {residual['residual_score']} "
                    f"(was {residual['original_score']}, −{residual['score_reduction']})"
                )
        if row.get("safety_impact"):
            st.warning(
                "Safety-impacting OT asset: test in non-production / staged environment "
                "and obtain asset-owner approval."
            )

    elif page == "What-if":
        st.write("Adjust weights and re-score a sample finding (FR-5.5).")
        wS = st.slider("Weight Severity", 0.0, 1.0, 0.20, 0.05)
        wL = st.slider("Weight Likelihood", 0.0, 1.0, 0.35, 0.05)
        wC = st.slider("Weight Criticality", 0.0, 1.0, 0.25, 0.05)
        wE = st.slider("Weight Exposure", 0.0, 1.0, 0.20, 0.05)
        total_w = wS + wL + wC + wE
        if abs(total_w - 1.0) > 0.01:
            st.warning(f"Weights sum to {total_w:.2f}, not 1.0 — results are still computed.")
        sample = ranked.iloc[0].to_dict()
        from vpe.scoring.components import load_scoring_config
        from vpe.scoring.model import score_one

        cfg = load_scoring_config()
        cfg = dict(cfg)
        cfg["weights"] = {
            "severity": wS,
            "likelihood": wL,
            "criticality": wC,
            "exposure": wE,
        }
        finding = {
            "cvss_score": sample.get("cvss_score"),
            "epss_score": sample.get("epss_score"),
            "epss_percentile": sample.get("epss_percentile"),
            "kev": sample.get("kev"),
        }
        asset = {
            "criticality": sample.get("criticality"),
            "safety_impact": sample.get("safety_impact"),
            "network_zone": sample.get("network_zone"),
            "internet_exposed": sample.get("internet_exposed"),
            "reachable_from_corporate_it": False,
            "remote_access_enabled": False,
        }
        result = score_one(finding, asset, cfg)
        st.write(
            f"Sample {sample.get('cve_id')} on {sample.get('asset_id')}: "
            f"**score {result['score']}** tier **{result['tier']}** "
            f"(baseline was {sample.get('score')} / {sample.get('tier')})"
        )
        st.json(result["explanation"]["components"])


if __name__ == "__main__":
    main()
