import csv
import shutil
from pathlib import Path

import pytest

from vpe.synth.scenarios import main as generate_scenarios
from vpe.synth.validation import validate_week3_outputs


def test_all_eight_week3_scenarios_are_valid():
    generate_scenarios()
    validate_week3_outputs()


def test_validator_rejects_s2_in_non_isolated_zone(tmp_path):
    source = Path("data/synthetic")

    for name in (
        "assets.csv",
        "findings.csv",
        "ground_truth.csv",
        "cve_enrichment.csv",
    ):
        shutil.copy2(source / name, tmp_path / name)

    with (tmp_path / "ground_truth.csv").open("r", newline="", encoding="utf-8-sig") as handle:
        truth = list(csv.DictReader(handle))

    s2 = next(row for row in truth if row["scenario_id"] == "S2")
    s2_asset_id = s2["asset_id"]

    assets_path = tmp_path / "assets.csv"

    with assets_path.open("r", newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = list(rows[0])

    s2_asset = next(row for row in rows if row["asset_id"] == s2_asset_id)
    s2_asset["network_zone"] = "dmz"
    s2_asset["zone"] = "dmz"

    with assets_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(
        RuntimeError,
        match="S2: network zone must be air-gapped",
    ):
        validate_week3_outputs(tmp_path)


def test_validator_rejects_cisco_smu_installed(tmp_path):
    source = Path("data/synthetic")

    for name in (
        "assets.csv",
        "findings.csv",
        "ground_truth.csv",
        "cve_enrichment.csv",
    ):
        shutil.copy2(source / name, tmp_path / name)

    truth_path = tmp_path / "ground_truth.csv"
    with truth_path.open(
        "r",
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        truth_rows = list(csv.DictReader(handle))

    scenario_1 = next(row for row in truth_rows if row["scenario_id"] == "S1")
    scenario_1_asset_id = scenario_1["asset_id"]

    assets_path = tmp_path / "assets.csv"

    with assets_path.open(
        "r",
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = list(rows[0])

    assert "web_ui_security_smu_installed" in fieldnames
    matching_rows = [row for row in rows if row["asset_id"] == scenario_1_asset_id]
    assert len(matching_rows) == 1

    matching_rows[0]["web_ui_security_smu_installed"] = "True"

    with assets_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(RuntimeError, match="S1: Cisco Web UI security SMU"):
        validate_week3_outputs(tmp_path)
