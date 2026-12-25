"""Unit tests for validation baselines and metrics."""

from __future__ import annotations

import pandas as pd
import pytest

from vpe.validation.baselines import (
    baseline_b1_cvss,
    baseline_b2_epss,
    baseline_b3_cvss_kev,
    compare_urgent,
    engine_view,
    run_all_baselines,
    tier_counts,
)
from vpe.validation.metrics import (
    explanation_completeness,
    ground_truth_agreement,
    kev_coverage,
    risk_reduction_curve,
    workload_reduction,
)


@pytest.fixture
def sample_df() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "finding_id": "F1",
                "asset_id": "A1",
                "cve_id": "CVE-1",
                "cvss_score": 9.8,
                "epss_score": 0.01,
                "kev": False,
                "internet_exposed": False,
                "reachable_from_corporate_it": False,
                "criticality": 2,
                "score": 40.0,
                "tier": "P3",
                "rank": 3,
                "S": 0.98,
                "L": 0.1,
                "C": 0.4,
                "E": 0.3,
                "explanation": '{"ok": true}',
            },
            {
                "finding_id": "F2",
                "asset_id": "A2",
                "cve_id": "CVE-2",
                "cvss_score": 5.0,
                "epss_score": 0.8,
                "kev": True,
                "internet_exposed": True,
                "reachable_from_corporate_it": True,
                "criticality": 5,
                "score": 90.0,
                "tier": "P1",
                "rank": 1,
                "S": 0.5,
                "L": 0.95,
                "C": 1.0,
                "E": 1.0,
                "explanation": '{"ok": true}',
            },
            {
                "finding_id": "F3",
                "asset_id": "A3",
                "cve_id": "CVE-3",
                "cvss_score": 7.5,
                "epss_score": 0.02,
                "kev": False,
                "internet_exposed": False,
                "reachable_from_corporate_it": True,
                "criticality": 4,
                "score": 65.0,
                "tier": "P2",
                "rank": 2,
                "S": 0.75,
                "L": 0.14,
                "C": 0.8,
                "E": 0.5,
                "explanation": "",
            },
        ]
    )


def test_b1_urgent_is_cvss_ge_7(sample_df: pd.DataFrame) -> None:
    b1 = baseline_b1_cvss(sample_df)
    assert int(b1["b_urgent"].sum()) == 2  # 9.8 and 7.5
    assert b1.iloc[0]["cve_id"] == "CVE-1"  # highest CVSS first


def test_b2_ranks_by_epss(sample_df: pd.DataFrame) -> None:
    b2 = baseline_b2_epss(sample_df)
    assert b2.iloc[0]["cve_id"] == "CVE-2"


def test_b3_boosts_kev(sample_df: pd.DataFrame) -> None:
    b3 = baseline_b3_cvss_kev(sample_df)
    assert bool(b3.loc[b3["cve_id"] == "CVE-2", "b_urgent"].iloc[0])


def test_engine_urgent_p1_p2(sample_df: pd.DataFrame) -> None:
    eng = engine_view(sample_df)
    assert int(eng["b_urgent"].sum()) == 2


def test_workload_reduction_formula() -> None:
    assert workload_reduction(30, 100) == pytest.approx(0.7)
    assert workload_reduction(0, 0) == 0.0


def test_compare_urgent(sample_df: pd.DataFrame) -> None:
    bases = run_all_baselines(sample_df)
    result = compare_urgent(bases)
    assert "workload_reduction" in result
    assert result["b1_urgent"] == 2
    assert result["engine_urgent"] == 2


def test_tier_counts(sample_df: pd.DataFrame) -> None:
    bases = run_all_baselines(sample_df)
    counts = tier_counts(bases)
    assert set(counts["baseline"]) == {"B1", "B2", "B3", "B4"}


def test_kev_coverage(sample_df: pd.DataFrame) -> None:
    cov = kev_coverage(sample_df)
    assert cov["kev_total"] == 1
    assert cov["coverage"] == 1.0
    assert cov["sc2_pass"] is True


def test_ground_truth_agreement(sample_df: pd.DataFrame) -> None:
    gt = pd.DataFrame(
        [
            {
                "scenario_id": "S1",
                "asset_id": "A2",
                "cve_id": "CVE-2",
                "expected_tier": "P1",
                "expected_action": "Patch",
            }
        ]
    )
    result = ground_truth_agreement(sample_df, gt)
    assert result["passed"] == 1
    assert result["all_pass"] is True


def test_risk_curve(sample_df: pd.DataFrame) -> None:
    curve = risk_reduction_curve(sample_df)
    assert len(curve) == 3
    assert curve["fraction_risk_removed"].iloc[-1] == pytest.approx(1.0)


def test_explanation_completeness(sample_df: pd.DataFrame) -> None:
    result = explanation_completeness(sample_df)
    assert result["complete"] == 2
    assert result["total"] == 3


def test_holdout_file_exists_and_has_ten_rows():
    from pathlib import Path

    p = Path("data/synthetic/holdout_scenarios.csv")
    assert p.exists()
    import pandas as pd

    df = pd.read_csv(p)
    assert len(df) >= 10


def test_expert_sample_export(tmp_path):
    from pathlib import Path

    from vpe.validation.expert_sample import export_expert_sample

    ranked = Path("data/synthetic/ranked_findings.csv")
    if not ranked.exists():
        import pytest

        pytest.skip("ranked_findings.csv not present")
    out = tmp_path / "sample.csv"
    sample = export_expert_sample(ranked, out, n=50)
    assert len(sample) == 50
    assert "expert_agrees_with_tier" in sample.columns
    assert out.exists()


def test_performance_benchmark_small():
    from pathlib import Path

    from vpe.validation.performance import benchmark_scoring

    assets = Path("data/synthetic/assets.csv")
    if not assets.exists():
        import pytest

        pytest.skip("assets.csv not present")
    results = benchmark_scoring(sizes=(50,))
    assert len(results) == 1
    assert results[0]["runtime_seconds"] < 300
    assert results[0]["n_ranked"] > 0
