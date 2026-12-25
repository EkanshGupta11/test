"""CLI entry for scoring: make score."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vpe.scoring.model import (
    aggregate_by_asset,
    aggregate_by_cve,
    run_scoring,
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Score and rank vulnerability findings")
    p.add_argument(
        "--assets",
        default="data/synthetic/assets.csv",
        help="Path to assets CSV",
    )
    p.add_argument(
        "--findings",
        default="data/synthetic/findings.csv",
        help="Path to findings CSV",
    )
    p.add_argument(
        "--enrichment",
        default="data/synthetic/cve_enrichment.csv",
        help="Path to CVE enrichment CSV",
    )
    p.add_argument(
        "--config",
        default="config/scoring.yaml",
        help="Scoring config YAML",
    )
    p.add_argument(
        "--output",
        default="data/synthetic/ranked_findings.csv",
        help="Output ranked CSV",
    )
    p.add_argument("--top", type=int, default=20, help="Print top N")
    args = p.parse_args(argv)

    ranked = run_scoring(
        assets_path=args.assets,
        findings_path=args.findings,
        enrichment_path=args.enrichment,
        config_path=args.config,
    )
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)

    # Serialize explanation as JSON string for CSV
    export = ranked.copy()
    if "explanation" in export.columns:
        export["explanation"] = export["explanation"].apply(
            lambda x: json.dumps(x) if isinstance(x, dict) else x
        )
    if "fired_overrides" in export.columns:
        export["fired_overrides"] = export["fired_overrides"].apply(
            lambda x: json.dumps(x) if isinstance(x, list) else x
        )
    if "flags" in export.columns:
        export["flags"] = export["flags"].apply(
            lambda x: json.dumps(x) if isinstance(x, list) else x
        )
    if "existing_controls" in export.columns:
        export["existing_controls"] = export["existing_controls"].apply(
            lambda x: json.dumps(x) if isinstance(x, list) else x
        )
    export.to_csv(out, index=False)

    print(f"Scored {len(ranked)} findings -> {out}")
    if not ranked.empty:
        print("\nTier counts:")
        print(ranked["tier"].value_counts().to_string())
        print(f"\nTop {args.top}:")
        cols = [
            c
            for c in [
                "rank",
                "tier",
                "score",
                "cve_id",
                "asset_id",
                "asset_class",
                "kev",
                "cvss_score",
                "epss_score",
            ]
            if c in ranked.columns
        ]
        print(ranked[cols].head(args.top).to_string(index=False))

        assets_agg = aggregate_by_asset(ranked)
        cve_agg = aggregate_by_cve(ranked)
        assets_agg.to_csv(out.parent / "ranked_assets.csv", index=False)
        cve_agg.to_csv(out.parent / "ranked_cves.csv", index=False)
        print(f"\nAsset aggregate: {len(assets_agg)} rows")
        print(f"CVE aggregate: {len(cve_agg)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
