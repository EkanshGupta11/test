# Handoff to Ekansh Gupta — Continuing the Project

**From:** Amey Sharma track (Engine and Product) — completed in this session  
**To:** Ekansh Gupta (Data and Validation) and ongoing joint work  

This handoff summarises what is done, what you should verify, what remains on the Data and Validation side, and how to integrate cleanly.

---

## 1. Current system state

| Capability | Status | How to exercise |
|------------|--------|-----------------|
| Offline enrichment (NVD/EPSS/KEV) | Done (your work) | make enrich |
| Synthetic assets/findings/ground truth | Done (your work) | data/synthetic/* |
| Composite scoring + tiers + overrides | Done | make score |
| Explanation object on every finding | Done | Ranked CSV / API |
| Asset and CVE aggregate rankings | Done | ranked_assets.csv, ranked_cves.csv |
| Compensating control catalogue (30) | Done | config/controls.yaml |
| Recommender + residual risk | Done | API or UI Control plan |
| Executive summary + exports | Done | make exports |
| REST API | Done | make run-api |
| Streamlit dashboard | Done | make run-ui |
| Unit tests (scoring + controls) | Done | 20 tests passing |

```bash
cd vuln-prioritiser-master
export PYTHONPATH=src
make score
make test
```

**Read first:** `amey.md` for full design rationale, architecture, and metrics.

---

## 2. Your next priorities (Data and Validation)

### 2.1 Validation package (src/vpe/validation/) — still empty

Implement per Execution Plan Weeks 4, 5, 8:

1. **baselines.py** — B1 CVSS-only, B2 EPSS-only, B3 CVSS+KEV, compare to engine (B4).
   - B1 urgent: CVSS >= 7.0
   - Engine urgent: tier in {P1, P2}

2. **metrics.py**
   - Workload reduction: 1 - (engine_urgent / B1_urgent)
   - KEV coverage on reachable/critical assets
   - Spearman rank correlation under weight +/-20% sensitivity
   - Risk-reduction curve: cumulative sum(L*C*E) removed vs fixes applied

3. **experiments.py** — run all baselines + engine; write tables for the validation report.

4. Hold-out: 10 extra scenarios not used while tuning (Week 8).

Suggested outputs under data/synthetic/validation/ and docs/validation-report.md.

### 2.2 Align ground truth with engine output

Planted-case results after scoring (approximate):

| Scenario | Engine | Notes |
|----------|--------|-------|
| S1 KEV internet gateway | P1 | Good |
| S2 High CVSS low EPSS air-gap | P4 | Good deprioritisation |
| S3 Medium CVSS + KEV | P1 | Good |
| S4 Unpatchable PLC | P3 + Mitigate path | Add expected control families to GT |
| S5 Reachable HMI | P2 | Near threshold; re-check if you change asset exposure |
| S6 Safety remote | P2 | Good |
| S7 Wide CVE | 176 assets, top P1 | Use CVE aggregate view |
| S8 Missing fields | Defaults + flags | Assert defaulted_criticality flags |

Extend ground_truth.csv with expected control families for OT cases. Add a CI check that planted cases do not regress.

### 2.3 Enrichment gaps (optional, high value)

Scoring already uses cvss_score, epss_score, epss_percentile, kev.

Useful additions in cve_enrichment.csv:

- cvss_attack_vector (NETWORK/LOCAL/...) — exposure modifier is already coded
- known_ransomware / KEV ransomware flag
- cvss_version_used
- CWE for finer control matching

### 2.4 Performance (SC-5)

Target: 10k assets / 100k findings under 5 minutes excluding first feed download.

Current path is a Python loop (fine for ~23k). For 100k, vectorise component math or batch by CVE. Time make score at 1k / 5k / 10k assets.

### 2.5 Expert review support (SC-7)

Export a sample of 50 ranked items (mix of tiers, IT/OT, KEV) as a review spreadsheet with a blank agree/comment column. Target >=80% agreement.

---

## 3. Config knobs (no code changes required)

All in config/scoring.yaml:

| Knob | Effect | Caution |
|------|--------|---------|
| weights.* | Rebalance S/L/C/E | Keep sum near 1 for additive mode |
| epss_transform | raw / sqrt / log / percentile | log previously broke SC-1; prefer sqrt or percentile |
| tiers.P1/P2.min_score | Size of urgent queue | SC-1 sensitive; re-run baselines after change |
| exposure_map | Zone scores | Must cover synthetic zone strings |
| overrides | Force/cap tiers | Keep rule IDs stable for audit |

Record modelling changes in docs/decisions.md.

New controls: append to config/controls.yaml only.

---

## 4. Integration contracts (do not break)

Ranked findings columns expected by API/UI:

finding_id, asset_id, cve_id, asset_class, asset_type, asset_name, network_zone, criticality, safety_impact, internet_exposed, patchable, patching_feasible, existing_controls, owner, sector, site_id, cvss_score, epss_score, epss_percentile, kev, status, score, tier, tier_label, target_action, S, L, C, E, fired_overrides, flags, explanation, rank

Asset fields scoring reads:

asset_id, criticality or criticality_level, safety_impact or safety_critical, network_zone or zone, internet_exposed, reachable_from_corporate_it, remote_access_enabled, patchable, patching_feasible, existing_controls, asset_type, asset_class

---

## 5. Suggested residual plan

| Focus | Owner | Gate |
|-------|--------|------|
| Baselines B1-B3 + comparison table | Ekansh | Week 4-5 |
| Sensitivity + hold-out + performance | Ekansh | Week 8 |
| Control-related GT + framework mapping check | Ekansh | Week 6 |
| Validation report draft | Ekansh | Week 8 |
| Docker compose offline demo | Joint | Week 9 |
| Fresh-machine README test | Joint | Week 9 |
| Final presentation + tagged release | Joint | Week 10 |

---

## 6. Known limitations (state in validation report)

1. SC-1 is config-sensitive; thresholds were tuned on this synthetic distribution.
2. Attack vector often missing in enrichment — defaults to NETWORK.
3. Ransomware KEV flag not yet in enrichment — related override rarely fires.
4. Score path uses cached enrichment (correct for offline MUST).
5. Expert review not run in this session — SC-7 open.
6. P4 population is small on current data.

---

## 7. Quick verification checklist

- [ ] PYTHONPATH=src python -m pytest tests/test_scoring.py tests/test_controls.py -q
- [ ] make score completes with sensible tier counts
- [ ] Spot-check S1-S8 against section 2.2
- [ ] Open data/synthetic/ranked_report.html
- [ ] make run-api and hit /summary
- [ ] make run-ui and open Control plan on an OT finding
- [ ] Log any config changes in docs/decisions.md

---

## 8. Code contact points

| Need | Module |
|------|--------|
| Formula / weights / tiers | config/scoring.yaml, scoring/components.py, model.py |
| New override | scoring/overrides.py + YAML + test |
| New control | config/controls.yaml only |
| Baselines | validation/baselines.py (you implement) |
| Synthetic data issues | synth/ (your package) |

---

**Bottom line:** Engine, controls, API, dashboard, and exports are implemented and tested. Your critical path is validation evidence (baselines, SC metrics, expert sample, validation-report.md) and any enrichment fields that sharpen overrides and controls. Keep configs versioned and the decision log current so ranking stays reproducible (SC-6) and auditable.
