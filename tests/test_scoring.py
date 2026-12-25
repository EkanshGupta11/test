"""Unit and integration tests for scoring components, overrides, and model."""

from __future__ import annotations

import math

import pandas as pd

from vpe.scoring.components import criticality, exposure, likelihood, severity
from vpe.scoring.model import score_dataframe, score_one
from vpe.scoring.overrides import (
    rule_high_cvss_low_epss_unexposed,
    rule_kev_internet_exposed,
)
from vpe.scoring.tiers import tier_from_score


def test_severity_normalises():
    s, meta = severity(7.5)
    assert math.isclose(s, 0.75)
    assert meta["input"] == 7.5


def test_severity_missing():
    s, meta = severity(None)
    assert s == 0.0
    assert "missing_cvss" in meta["flags"]


def test_likelihood_kev_floor():
    L, meta = likelihood(epss_score=0.01, kev=True, ransomware=False)
    assert L >= 0.90
    assert meta["kev"] is True


def test_likelihood_ransomware():
    L, meta = likelihood(epss_score=0.01, kev=True, ransomware=True)
    assert L == 1.0


def test_criticality_map_and_safety():
    C, meta = criticality(5, safety_impact=False)
    assert math.isclose(C, 1.0)
    C2, meta2 = criticality(5, safety_impact=True)
    assert math.isclose(C2, 1.0)  # capped
    C3, meta3 = criticality(4, safety_impact=True)
    assert C3 > 0.80
    assert "safety_uplift" in meta3["flags"]


def test_criticality_default():
    C, meta = criticality(None)
    assert "defaulted_criticality" in meta["flags"]
    assert math.isclose(C, 0.60)


def test_exposure_internet():
    E, meta = exposure(network_zone="corporate", internet_exposed=True)
    assert math.isclose(E, 1.0)


def test_exposure_air_gapped():
    E, meta = exposure(network_zone="air_gapped", internet_exposed=False)
    assert E <= 0.15


def test_tier_thresholds():
    assert tier_from_score(90) == "P1"
    assert tier_from_score(65) == "P2"
    assert tier_from_score(40) == "P3"
    assert tier_from_score(10) == "P4"


def test_override_kev_internet():
    tier, rule = rule_kev_internet_exposed("P3", {"kev": True}, {"internet_exposed": True})
    assert tier == "P1"
    assert rule == "kev_internet_exposed"


def test_override_cap_high_cvss_low_epss():
    tier, rule = rule_high_cvss_low_epss_unexposed(
        "P1",
        {"cvss_score": 9.8, "epss_score": 0.005},
        {"internet_exposed": False, "network_zone": "air_gapped"},
    )
    assert tier == "P3"
    assert rule == "high_cvss_low_epss_unexposed"


def test_score_one_baseline():
    finding = {
        "cvss_score": 9.8,
        "epss_score": 0.5,
        "kev": True,
        "ransomware": False,
    }
    asset = {
        "criticality": 5,
        "safety_impact": False,
        "network_zone": "internet_edge",
        "internet_exposed": True,
        "reachable_from_corporate_it": True,
        "remote_access_enabled": False,
    }
    result = score_one(finding, asset)
    assert result["score"] > 70
    assert result["tier"] in {"P1", "P2"}
    assert "explanation" in result
    assert "components" in result["explanation"]


def test_score_dataframe_deterministic():
    assets = pd.DataFrame(
        [
            {
                "asset_id": "A1",
                "asset_name": "srv",
                "asset_class": "IT",
                "asset_type": "Server",
                "criticality": 4,
                "safety_impact": False,
                "network_zone": "dmz",
                "internet_exposed": True,
                "reachable_from_corporate_it": True,
                "remote_access_enabled": False,
                "patchable": "Yes",
                "existing_controls": "[]",
            }
        ]
    )
    findings = pd.DataFrame(
        [
            {
                "finding_id": "F1",
                "asset_id": "A1",
                "cve_id": "CVE-2020-0001",
                "cvss_score": 9.0,
                "epss_score": 0.2,
                "kev": True,
                "status": "open",
            },
            {
                "finding_id": "F2",
                "asset_id": "A1",
                "cve_id": "CVE-2020-0002",
                "cvss_score": 5.0,
                "epss_score": 0.01,
                "kev": False,
                "status": "open",
            },
        ]
    )
    r1 = score_dataframe(findings, assets)
    r2 = score_dataframe(findings, assets)
    assert list(r1["cve_id"]) == list(r2["cve_id"])
    assert list(r1["score"]) == list(r2["score"])
    assert r1.iloc[0]["score"] >= r1.iloc[1]["score"]


def test_property_kev_never_lowers_tier():
    finding = {"cvss_score": 6.0, "epss_score": 0.02, "kev": False}
    asset = {
        "criticality": 3,
        "safety_impact": False,
        "network_zone": "corporate",
        "internet_exposed": False,
    }
    without = score_one(finding, asset)
    finding2 = dict(finding, kev=True)
    with_kev = score_one(finding2, asset)
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    assert order[with_kev["tier"]] <= order[without["tier"]]
