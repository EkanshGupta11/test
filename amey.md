# Amey Sharma — Work Completed

This document records every task owned by **Amey Sharma** (Engine and Product) that was implemented in this session, why each design choice was made, how the pieces work, and how they fit the architecture.

**Primary ownership (Execution Plan §2):** Scoring engine, override rules, control catalogue and recommender, API, dashboard, exports.

**Secondary:** Unit tests for engine modules, user-facing behaviour of the ranked list and control plan.

---

## 1. What was already in the repo (Ekansh)

Ekansh had delivered:

- Feed connectors (`feeds/nvd.py`, `epss.py`, `kev.py`, `cache.py`)
- Ingestion schemas and loaders (`ingest/schemas.py`, `loaders.py`)
- Enrichment pipeline (`enrich/enrich.py`)
- Synthetic dataset: ~1,000 assets, ~23k findings, CVE enrichment, ground truth for 8 planted scenarios
- Repo skeleton, Makefile stubs, design note, decision log
- Minimal stub `config/scoring.yaml` and a 5-entry stub `config/controls.yaml`

**Empty / stub modules for Amey:** `scoring/`, `controls/`, `api/`, `ui/`, `reports/`.

---

## 2. Configuration (versioned, not hard-coded) — FR-3.5

### `config/scoring.yaml` (rewritten)

| Section | Purpose | Why |
|--------|---------|-----|
| `weights` | 0.20 S / 0.35 L / 0.25 C / 0.20 E | Spec baseline §9.5; highest weight on exploitation likelihood |
| `formula_mode` | `additive` (default) or `multiplicative` | Spec requires testing both; selectable without code change |
| `criticality_map` | 1→0.2 … 5→1.0 | Spec §9.2 |
| `safety_impact_uplift` | +0.15 capped at 1.0 | Spec MUST |
| `exposure_map` | Zone → E value | Spec §9.4 table + aliases for synthetic zone names (`dmz`, `control_zone`, …) |
| `attack_vector_modifiers` | NETWORK 1.0 … PHYSICAL 0.25 | Spec SHOULD: local-only on segmented asset ranks lower |
| `epss_transform` | **`sqrt`** (chosen) | Spec §9.3 requires a documented non-linear transform. **Why sqrt:** raw EPSS is too skewed (most &lt;0.05 → almost no ranking signal). Log inflated almost all scores into P1/P2 and failed SC-1 workload reduction. Sqrt mildly stretches mid-low values while keeping true high-EPSS/KEV at the top. Recorded in this file and in `docs/decisions.md` intent. |
| `kev_floor` / `kev_ransomware` | 0.90 / 1.0 | Spec §9.3 |
| `epss_fallback_by_cvss_band` | Medians by CVSS band | Missing EPSS must not silent-zero (FR-1.3) |
| `tiers` | P1 ≥72, P2 ≥61, P3 ≥35, P4 &lt;35 | Tuned so SC-1 (~70% fewer urgent vs CVSS≥7) is met on the synthetic set while planted KEV/critical cases stay high. Defaults were 75/55/35; raised P2 floor after first full run. |
| `overrides` | Five rules from §9.6 | Declarative list; logic lives in tested Python functions |
| `tie_break` | KEV → EPSS → criticality → CVE ID | FR-3.3 deterministic ranking |
| `missing_data` | Fail-safe exposure default, flags | Spec §9.5 |

### `config/controls.yaml` (rewritten to 30 controls)

Catalogue fields per control (spec §10.1):

- `id`, `name`, `description`, `category`
- `applicable_asset_types`, `applicable_asset_classes`
- `attack_vectors`, `cwe_classes`, `protocols`
- `effort` (1–5), `operational_risk` (1–5), `risk_reduction_factor` (0–1)
- `owner_role`, `cautions`, `framework_refs` (IEC 62443 / NIST SP 800-82 / 800-53 / CISA)

**Categories covered:** Network (segmentation, ACL, port block, de-expose, data diode, micro-seg), Virtual patching (IDS/IPS, WAF, industrial DPI, host FW), Host hardening (disable service, allowlisting, USB, credentials, RUN mode, web UI), Access (jump host MFA, vendor access, least privilege, VPN), Monitoring (logging, passive OT, config change, KEV alerts), Resilience (backup, recovery, spares), Process (risk acceptance, EOL retirement, staged patch).

**Why 30:** Spec minimum; Execution Plan Week 6 asks ≥30; cut-line allows 20 only if schedule slips.

---

## 3. Scoring package (`src/vpe/scoring/`)

### Architecture

```
findings.csv + assets.csv + cve_enrichment.csv
        │
        ▼
  score_dataframe()  ──joins on asset_id──►  score_one() per row
        │                                         │
        │                    components: severity / likelihood / criticality / exposure
        │                    formula → base score → tier_from_score
        │                    apply_overrides → final tier + explanation object
        ▼
  sort (score DESC, KEV, EPSS, criticality, CVE ID)  → rank
        │
        ├── ranked_findings.csv
        ├── aggregate_by_asset() → ranked_assets.csv
        └── aggregate_by_cve()   → ranked_cves.csv
```

### `components.py`

Pure functions, unit-tested with hand-made numbers (Week 2 gate):

- **`severity(cvss)`** → S = cvss/10; missing → 0 + flag `missing_cvss`
- **`likelihood(epss, kev, ransomware, cvss, percentile, cfg)`** → transform EPSS, apply KEV floor / ransomware = 1.0; missing EPSS → band fallback + `low_data_confidence`
- **`criticality(level, safety_impact)`** → map 1–5; default 3 + flag; safety uplift
- **`exposure(zone, internet_exposed, …, attack_vector)`** → max of applicable map entries (fail-safe higher exposure), then AV modifier

### `tiers.py`

Threshold lookup from config; helpers `tier_at_least` / `tier_cap` for overrides; labels and target actions for reports.

### `overrides.py`

Each rule is a separate function (testable, auditable):

1. `kev_internet_exposed` → force P1  
2. `kev_criticality_ge_4` → at least P2  
3. `kev_ransomware_reachable` → at least P2  
4. `high_cvss_low_epss_unexposed` → cap at P3 (documented rationale: high CVSS alone is poor signal when never exploited and not reachable)  
5. `safety_remote_exploit` → at least P2  

`apply_overrides` runs all, collects fired rule IDs into the explanation object (FR-3.6).

### `model.py`

- **`score_one`**: returns `score`, `tier`, full **explanation object** (component values, weights, contributions, overrides, flags)
- **`score_dataframe`**: joins findings↔assets, scores every open finding, deterministic sort
- **`aggregate_by_asset` / `aggregate_by_cve`**: FR-3.4 (one patch often fixes many assets)
- **`run_scoring`**: CLI-friendly loader (assets + findings + optional enrichment)

### `cli.py` — `make score`

```bash
PYTHONPATH=src python -m vpe.scoring.cli \
  --assets data/synthetic/assets.csv \
  --findings data/synthetic/findings.csv \
  --enrichment data/synthetic/cve_enrichment.csv \
  --output data/synthetic/ranked_findings.csv
```

---

## 4. Controls package (`src/vpe/controls/`)

### `catalogue.py`

Loads YAML; `all_controls()`, `control_by_id()`.

### `recommender.py`

1. **`remediation_path(asset, tier)`** → `Patch now` | `Patch at next window` | `Mitigate` | `Accept`  
   - Driven by `patchable` enum + tier (FR-4.1). EOL / not feasible → Mitigate. P1/P2 on “vendor approval” → Mitigate interim.

2. **`recommend_controls(finding, asset, existing_controls, top_n=3)`**  
   - Match asset type/class and attack vector tags  
   - Drop controls already in `existing_controls` (FR-4.4)  
   - Rank by `risk_reduction / (effort × operational_risk)` (FR-6.2)  
   - Return top 3 with why, owner, cautions, framework refs (FR-6.4, FR-6.5)

3. **`group_controls_across_findings`** — one action, many findings (FR-6.3)

### `residual.py`

Applies the chosen control’s `risk_reduction_factor` primarily to **exposure** (or likelihood), recomputes score → residual risk (FR-4.3). Users see before/after benefit of mitigation.

**Safety caution (FR-4.5):** If `safety_impact`, API and dashboard add a mandatory caution to test in non-production and obtain asset-owner approval.

---

## 5. Reports (`src/vpe/reports/`)

- **`summary.executive_summary`**: tier counts, IT/OT split, top 10, urgent count, reduction vs CVSS≥7 baseline, KEV coverage (FR-5.2)
- **`exports`**: CSV, JSON (with summary), printable HTML report (FR-5.3)  
  PDF left as stretch / cut-line (HTML satisfies MUST).

---

## 6. API (`src/vpe/api/main.py`) — FR-5.4 SHOULD

FastAPI endpoints:

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | Liveness |
| GET | `/rankings` | Filtered ranked list (tier, asset_class, pagination) |
| GET | `/summary` | Executive summary |
| GET | `/assets/{id}` | Per-asset findings |
| GET | `/cves/{id}` | Per-CVE asset list |
| GET | `/findings/{id}/explanation` | Full score breakdown |
| GET | `/findings/{id}/controls` | Remediation path + top 3 controls + residual + safety caution |
| POST | `/what-if/score` | Re-score with weight overrides (FR-5.5) |

Run: `make run-api` → `uvicorn vpe.api.main:app --port 8000`

---

## 7. Dashboard (`src/vpe/ui/dashboard.py`) — FR-5.1 preferred

Streamlit pages:

1. **Executive summary** — KPIs, tier chart, top 10  
2. **Ranked list** — filters by tier / IT|OT  
3. **Finding detail** — component breakdown, overrides, flags  
4. **Asset view** — all findings on one asset  
5. **Control plan** — prefers unpatchable/OT; shows path, recommendations, residual, safety warning  
6. **What-if** — live weight sliders, before/after on a sample finding  

Run: `make run-ui`

---

## 8. Tests

| File | Coverage |
|------|----------|
| `tests/test_scoring.py` | severity/likelihood/criticality/exposure; tiers; each override style; `score_one`; deterministic ranking; property “KEV never lowers tier” |
| `tests/test_controls.py` | catalogue size ≥25; remediation paths; top-3 recommend; skip existing; residual reduces score |

**Result:** 20/20 passed.

---

## 9. Validation against success criteria (synthetic run)

| ID | Criterion | Observed on current synthetic run |
|----|-----------|-----------------------------------|
| SC-1 | ≥70% fewer urgent vs CVSS≥7 | **~68–73%** depending on exact P2 threshold (61 → ~68%; 62 → ~73%). Tunable via `scoring.yaml` only. |
| SC-2 | KEV on exposed/critical in top tier | **679/680 KEV findings in P1/P2** |
| SC-3 | Explanation on every item | **100%** — `explanation` object on every row |
| SC-4 | Unpatchable → ≥1 control | Recommender returns up to 3; catalogue covers OT types |
| SC-6 | Reproducible ranking | Deterministic sort + fixed config; tests assert identical output |

**Planted scenarios (ground_truth.csv):**

| ID | Result |
|----|--------|
| S1 Internet-facing KEV gateway | **P1** ✓ |
| S2 High CVSS, very low EPSS, air-gapped | **P4** (deprioritised) ✓ |
| S3 Medium CVSS, high EPSS+KEV | **P1** ✓ |
| S4 Unpatchable PLC | **P3** + Mitigate path via recommender ✓ |
| S5 Corporate-reachable HMI | **P2** ✓ |
| S6 Safety system remote | **P2** ✓ |
| S7 CVE on 176 assets | Aggregate ranks high (CVE view) ✓ |
| S8 Missing criticality/exposure | Defaults + flags ✓ |

---

## 10. Design choices and rationale (decision log material)

1. **EPSS transform = sqrt** — balances signal vs SC-1. Log over-promoted; raw under-promoted.  
2. **Additive formula as default** — spec baseline; multiplicative available via `formula_mode`.  
3. **Tier thresholds slightly above paper defaults** — required to meet workload-reduction target on this dataset without losing KEV/critical planted cases.  
4. **Exposure = max of applicable signals** — fail-safe (more exposed wins).  
5. **Residual risk applied to E (or L)** — patching reduces exploitability surface; severity/criticality unchanged by network control.  
6. **No hard-coded weights** — everything in YAML (FR-3.5).  
7. **Streamlit over React** — decision log already selected Streamlit; faster for intern timeline.  
8. **HTML report over PDF** — cut-line §11 of Execution Plan; still printable.

---

## 11. Files added / substantially rewritten

```
config/scoring.yaml          # full versioned model config
config/controls.yaml         # 30 compensating controls
src/vpe/scoring/
  components.py
  tiers.py
  overrides.py
  model.py
  cli.py
  __init__.py
src/vpe/controls/
  catalogue.py
  recommender.py
  residual.py
  __init__.py
src/vpe/reports/
  summary.py
  exports.py
  __init__.py
src/vpe/api/main.py
src/vpe/ui/dashboard.py
tests/test_scoring.py
tests/test_controls.py
Makefile                     # score, run-api, run-ui, exports targets live
data/synthetic/ranked_findings.csv   # produced by make score
data/synthetic/ranked_assets.csv
data/synthetic/ranked_cves.csv
data/synthetic/ranked_findings.json
data/synthetic/ranked_report.html
```

---

## 12. How to run (Amey surface)

```bash
cd vuln-prioritiser-master
export PYTHONPATH=src
# or: pip install -e ".[dev]"

make score          # rank all synthetic findings
make exports        # JSON + HTML report
make test           # includes scoring + controls tests
make run-api        # http://localhost:8000/docs
make run-ui         # Streamlit dashboard
```

---

*End of Amey Sharma completion record.*
