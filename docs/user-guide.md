# User & Admin Guide — Risk-Based Vulnerability Prioritisation Engine

## 1. What this software does

Produces a **ranked remediation list** for IT and OT findings by combining:

- **CVSS** (severity)
- **EPSS** (exploitation likelihood)
- **CISA KEV** (known exploitation)
- **Asset criticality** (including safety impact)
- **Network exposure**

Where patching is not feasible (typical for OT), it recommends **compensating controls** and estimates residual risk.

It does **not** scan networks, deploy patches, or use real CII operator data. Only synthetic and public feeds are used.

## 2. Requirements

- Python 3.11+ (3.12–3.14 fine)
- Optional: Docker for offline demo

```text
pip install -e ".[dev]"
```

On Windows PowerShell:

```powershell
cd vuln-prioritiser
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## 3. Quick start (sample data)

From the repository root:

```powershell
# Rank findings (uses data/synthetic/*)
python -m vpe.scoring.cli

# Exports
python -c "from pathlib import Path; import pandas as pd; from vpe.reports.exports import export_json, export_html; from vpe.reports.summary import executive_summary, cvss_only_baseline_urgent; df=pd.read_csv('data/synthetic/ranked_findings.csv'); s=executive_summary(df, cvss_only_baseline_urgent(df)); export_json(df, 'data/synthetic/ranked_findings.json', s); export_html(df, 'data/synthetic/ranked_report.html', s)"

# Validation report
python -m vpe.validation.experiments

# API
python -m uvicorn vpe.api.main:app --host 127.0.0.1 --port 8000

# Dashboard
python -m streamlit run src/vpe/ui/dashboard.py --server.port 8501
```

Or with Make (Git Bash / WSL):

```bash
make score && make exports && make validate
make run-api
make run-ui
```

**Usability target (NFR-8):** a new user should reach a ranked list in under 10 minutes using this guide and the sample CSVs.

## 4. Input data formats

### Assets CSV (required columns include)

`asset_id`, `asset_class` (IT|OT), `asset_type`, `criticality` (1–5), `safety_impact`, `network_zone`, `internet_exposed`, `reachable_from_corporate_it`, `remote_access_enabled`, `patchable`, `existing_controls`, …

### Findings CSV

`finding_id`, `asset_id`, `cve_id`, `status` (open|…), optional detection metadata.

Validate with:

```powershell
python -c "from vpe.ingest.loaders import load_assets_csv, load_findings_csv; print(load_assets_csv('data/synthetic/assets.csv')[1]); print(load_findings_csv('data/synthetic/findings.csv')[1])"
```

(Adjust import names if your loaders expose different helpers — see `src/vpe/ingest/loaders.py`.)

## 5. Configuration

All scoring knobs live in **`config/scoring.yaml`** (not hard-coded):

- `weights` — S / L / C / E
- `epss_transform` — `sqrt` (default), `raw`, `log`, `percentile`
- `tiers` — P1–P4 min scores
- `overrides` — KEV / safety force rules
- `exposure_map` — zone → exposure

Controls catalogue: **`config/controls.yaml`**.

Record modelling changes in **`docs/decisions.md`**.

## 6. Reading a score

Each ranked row has:

| Field | Meaning |
|-------|---------|
| `score` | 0–100 composite risk priority |
| `tier` | P1 Critical … P4 Low |
| `S,L,C,E` | Component values after transforms |
| `fired_overrides` | Rules that changed the tier |
| `flags` | Missing data / defaults |
| `explanation` | JSON breakdown for audit |

**Remediation path** (API / control plan): Patch now | Patch at next window | Mitigate | Accept.

## 7. Compensating controls

For unpatchable findings the recommender:

1. Matches attack vector / CWE / asset type tags  
2. Drops controls already in `existing_controls`  
3. Ranks by risk reduction / (effort × operational risk)  
4. Returns top 3 + residual score after the first control  

Safety-impacting OT items include a staging / owner-approval caution.

## 8. Offline mode

Feed snapshots under `data/raw/` (or cache paths used by `vpe.feeds`) allow enrichment without live NVD/EPSS/KEV calls. Snapshot dates are recorded on outputs (FR-1.1).

## 9. API (selected)

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | Liveness |
| GET | `/rankings` | Ranked list (filters) |
| GET | `/summary` | Executive numbers |
| GET | `/assets/{id}` | Per-asset view |
| GET | `/cves/{id}` | Per-CVE view |
| GET | `/findings/{id}/explanation` | Score breakdown |
| GET | `/findings/{id}/controls` | Control recommendations |
| POST | `/what-if/score` | Re-score with altered weights/attrs |

OpenAPI: `http://127.0.0.1:8000/docs`

## 10. Docker

```bash
docker compose up --build
```

- API: `http://localhost:8000`  
- UI: `http://localhost:8501`

## 11. Tests & validation

```powershell
python -m pytest -v
python -m vpe.validation.experiments
```

Artefacts: `data/synthetic/validation/`, `docs/validation-report.md`.

Expert review sample for SC-7:  
`data/synthetic/validation/expert_review_sample.csv` — fill `expert_agrees_with_tier`.

## 12. Security & privacy notes

- Process inventory data locally; do not commit real CII inventories  
- No secrets in the repo; inputs validated; no `eval` of uploads  
- Outputs should be marked according to your organisation’s handling rules  

## 13. Troubleshooting

| Issue | Fix |
|-------|-----|
| `export` not recognised | PowerShell: `$env:PYTHONPATH = "src"` |
| Empty rankings | Run scoring CLI first; check `status=open` findings |
| Import errors | `pip install -e ".[dev]"` from repo root inside venv |
| NVD rate limits | Use cached snapshots; offline mode |
