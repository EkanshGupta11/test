from pathlib import Path

import yaml

from vpe.synth.assets import generate_assets
from vpe.synth.findings import build_findings


def test_unreviewed_cpe_mappings_are_excluded_from_production_findings(tmp_path):
    mapping_path = Path("config/product_cve_map.yaml")
    config = yaml.safe_load(mapping_path.read_text(encoding="utf-8-sig"))

    assets = generate_assets(
        Path("config/synthetic.yaml"),
        tmp_path / "assets.csv",
    )

    {asset.asset_id: asset for asset in assets}
    generated = build_findings(assets, mapping_path)
    generated_pairs = {(item.asset_id, item.cve_id) for item in generated}

    assert generated_pairs
    assert len(generated_pairs) == len(generated)

    scenario_cves = {row["cve_id"] for row in config.get("scenario_cves", [])}

    for family in config["product_families"]:
        status = str(family.get("mapping_review_status", "")).casefold()

        if "cpe-derived" not in status:
            continue

        candidate_cves = {
            mapping["cve_id"] for mapping in family.get("mappings", [])
        } - scenario_cves

        matching_asset_ids = {
            asset.asset_id
            for asset in assets
            if asset.vendor == family["vendor"] and asset.product == family["product"]
        }

        assert not any(
            asset_id in matching_asset_ids and cve_id in candidate_cves
            for asset_id, cve_id in generated_pairs
        ), (
            f"Unreviewed CPE-derived mappings generated production findings "
            f"for {family['vendor']} / {family['product']}."
        )


def test_cpe_derived_mappings_retain_review_evidence():
    config = yaml.safe_load(Path("config/product_cve_map.yaml").read_text(encoding="utf-8-sig"))

    reviewed_families = {
        "Canonical": "Ubuntu Server",
        "Apache": "HTTP Server",
    }

    for vendor, product in reviewed_families.items():
        family = next(
            item
            for item in config["product_families"]
            if item["vendor"] == vendor and item["product"] == product
        )

        assert family["mapping_review_status"] == (
            "CPE-derived; manual applicability review remains required."
        )

        for mapping in family["mappings"]:
            assert mapping.get("affected_versions")
            assert mapping.get("nvd_cpe_evidence")
            assert mapping.get("nvd_response_files")
