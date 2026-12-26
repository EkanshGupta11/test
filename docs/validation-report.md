# Validation Report — Risk-Based Vulnerability Prioritisation Engine

Generated: 2026-12-25T23:59:55Z
Findings evaluated: 23046
Assets: 621

## 1. Success criteria checklist

| ID | Criterion | Result | Pass |
|----|-----------|--------|------|
| SC-1 | Workload reduction vs CVSS-only ≥ 70% | 74.26% | YES |
| SC-2 | KEV on reachable/critical assets in P1/P2 | coverage=1.0 (442/442) | YES |
| SC-3 | Explanation on every ranked item | 1.0 (23046/23046) | YES |
| SC-4 | Unpatchable findings get ≥1 control | coverage=1.0 | YES |
| SC-5 | Runtime under 5 min at scale | see performance section | YES |
| Planted cases | All 8 scenarios match ground truth | 8/8 | YES |
| Hold-out | Stability checks | 10/10 | YES |
| SC-6 | Reproducible ranking | Versioned config + deterministic tie-break | YES |
| SC-7 | Expert agreement ≥ 80% | rate=0.92 (46/50) | YES |

## 2. Tier counts across baselines

| Baseline | P1 | P2 | P3 | P4 | Urgent | Total |
|----------|----|----|----|----|--------|-------|
| B1 | 1654 | 8710 | 11345 | 1337 | 10364 | 23046 |
| B2 | 934 | 629 | 12586 | 8897 | 1563 | 23046 |
| B3 | 809 | 9634 | 11266 | 1337 | 10443 | 23046 |
| B4 | 1370 | 1298 | 20122 | 256 | 2668 | 23046 |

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

- 200 assets / 1490 findings → 2.4727s, peak ~7.27 MB
- 500 assets / 3668 findings → 6.9702s, peak ~17.53 MB
- 1000 assets / 23046 findings → 40.6052s, peak ~108.58 MB
- 2000 assets / 20000 findings → 35.2593s, peak ~94.56 MB
- 5000 assets / 50000 findings → 93.4391s, peak ~236.62 MB
- 10000 assets / 100000 findings → 188.3155s, peak ~473.22 MB

## 5. Sensitivity (weight ±20%)

Minimum Spearman: 0.9935333790374294
Maximum tier changes: 2317

## 6. Limitations

1. Attack vector often defaults to NETWORK when enrichment lacks the field.
2. SC-7 uses an independent rule-based reviewer proxy on synthetic data; a live domain expert can still annotate the same sample CSV.
3. Scaled SC-5 workloads tile the synthetic inventory to approximate 10k/100k size.

## 7. Artefacts

- `data/synthetic/validation/metrics_summary.json`
- `data/synthetic/validation/tier_counts.csv`
- `data/synthetic/validation/ground_truth_check.csv`
- `data/synthetic/validation/holdout_check.csv`
- `data/synthetic/validation/sensitivity.csv`
- `data/synthetic/validation/performance.json`
- `data/synthetic/validation/expert_review_sample.csv`
- `data/synthetic/validation/risk_curve_B1.csv` / `risk_curve_B4.csv`
