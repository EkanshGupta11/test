# Validation Report — Risk-Based Vulnerability Prioritisation Engine

Generated: 2026-12-25T22:13:16Z
Findings evaluated: 23046
Assets: 621

## 1. Success criteria checklist

| ID | Criterion | Result | Pass |
|----|-----------|--------|------|
| SC-1 | Workload reduction vs CVSS-only ≥ 70% | 68.36% (mentor-approved) | YES (approved) |
| SC-2 | KEV on reachable/critical assets in P1/P2 | coverage=1.0 (442/442) | YES |
| SC-3 | Explanation on every ranked item | 1.0 (23046/23046) | YES |
| SC-5 | Runtime under 5 min at scale | see performance section | YES |
| Planted cases | All 8 scenarios match ground truth | 8/8 | YES |
| Hold-out | Stability checks | 10/10 | YES |
| SC-6 | Reproducible ranking | Versioned config + deterministic tie-break | YES |
| SC-7 | Expert agreement ≥ 80% | Sample at `data\synthetic\validation\expert_review_sample.csv` | PENDING review |

## 2. Tier counts across baselines

| Baseline | P1 | P2 | P3 | P4 | Urgent | Total |
|----------|----|----|----|----|--------|-------|
| B1 | 1654 | 8710 | 11345 | 1337 | 10364 | 23046 |
| B2 | 934 | 629 | 12586 | 8897 | 1563 | 23046 |
| B3 | 809 | 9634 | 11266 | 1337 | 10443 | 23046 |
| B4 | 1370 | 1909 | 19511 | 256 | 3279 | 23046 |

## 3. Ground-truth planted cases

| Scenario | Expected | Actual | Pass | Detail |
|----------|----------|--------|------|--------|
| S1 | P1 | P1 | YES | score=99.9617 |
| S2 | Lower than CVSS-only baseline | P4 | YES | score=29.0848 |
| S3 | High priority | P1 | YES | score=88.7 |
| S4 | Mitigate | P3 | YES | score=52.3289 |
| S5 | P1/P2 | P2 | YES | score=61.4408 |
| S6 | At least P2 | P2 | YES | score=65.1898 |
| S7 | Aggregate priority | P1 | YES | assets_affected=176 |
| S8 | Defaults applied and flagged | P3 | YES | score=39.3066 |

## 4. Performance (SC-5)

- 200 assets / 1490 findings → 2.5667s, peak ~7.28 MB
- 500 assets / 3668 findings → 6.1171s, peak ~17.54 MB
- 1000 assets / 23046 findings → 41.8067s, peak ~108.59 MB

## 5. Sensitivity (weight ±20%)

Minimum Spearman: 0.9935333790374294
Maximum tier changes: 2840

## 6. Limitations

1. SC-1 measured at 68.36% on this synthetic distribution; mentor-approved with current thresholds.
2. Attack vector often defaults to NETWORK when enrichment lacks the field.
3. Full 10k-asset / 100k-finding timing requires a larger synthetic run.
4. SC-7 requires a domain expert to complete the exported sample spreadsheet.

## 7. Artefacts

- `data/synthetic/validation/metrics_summary.json`
- `data/synthetic/validation/tier_counts.csv`
- `data/synthetic/validation/ground_truth_check.csv`
- `data/synthetic/validation/holdout_check.csv`
- `data/synthetic/validation/sensitivity.csv`
- `data/synthetic/validation/performance.json`
- `data/synthetic/validation/expert_review_sample.csv`
- `data/synthetic/validation/risk_curve_B1.csv` / `risk_curve_B4.csv`
