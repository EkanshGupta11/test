"""Tests for control catalogue and recommender."""

from __future__ import annotations

from vpe.controls.catalogue import all_controls, control_by_id
from vpe.controls.recommender import recommend_controls, remediation_path
from vpe.controls.residual import apply_reduction


def test_catalogue_minimum_size():
    controls = all_controls()
    assert len(controls) >= 25
    assert control_by_id("NET-SEG-01") is not None


def test_remediation_path_unpatchable():
    path = remediation_path({"patchable": "No (end-of-life)", "patching_feasible": False}, "P1")
    assert path == "Mitigate"


def test_remediation_path_patch_now():
    path = remediation_path({"patchable": "Yes", "patching_feasible": True}, "P1")
    assert path == "Patch now"


def test_recommend_top3():
    finding = {"attack_vector": "NETWORK", "kev": True}
    asset = {"asset_type": "PLC", "asset_class": "OT", "patchable": "No (end-of-life)"}
    recs = recommend_controls(finding, asset, existing_controls=[], top_n=3)
    assert 1 <= len(recs) <= 3
    assert "id" in recs[0]
    assert "risk_reduction_factor" in recs[0]
    assert "framework_refs" in recs[0]


def test_skips_existing_controls():
    finding = {"attack_vector": "NETWORK"}
    asset = {"asset_type": "Server", "asset_class": "IT"}
    recs = recommend_controls(
        finding, asset, existing_controls=["NET-SEG-01", "network segmentation"]
    )
    ids = {r["id"] for r in recs}
    assert "NET-SEG-01" not in ids


def test_residual_reduces_score():
    result = apply_reduction(score=80.0, S=0.9, L=0.9, C=0.8, E=0.8, reduction_factor=0.5)
    assert result["residual_score"] < result["original_score"]
