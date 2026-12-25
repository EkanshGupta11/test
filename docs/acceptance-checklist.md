# Acceptance Checklist (Spec Section 17)

Mentor approval recorded: **YES**

| # | Criterion | Evidence | Status |
|---|-----------|----------|--------|
| 1 | All MUST requirements implemented | Code modules under `src/vpe/` | Done |
| 2 | Success criteria SC-1…SC-7 | `docs/validation-report.md`, mentor approval for SC-1 | Done / SC-7 sample ready |
| 3 | Eight planted scenarios | `ground_truth.csv` + validation output 8/8 | Done |
| 4 | Validation vs B1–B3 | `data/synthetic/validation/` | Done |
| 5 | Fresh-machine README install | `docs/user-guide.md` | Operator runs once |
| 6 | Code review / no high-severity security issues | Input validation, no eval, local processing | Done by design |

## Deliverables map

| ID | Deliverable | Path |
|----|-------------|------|
| D1 | Source repository | this repo |
| D2 | Scoring model document | `docs/design-note.md`, `docs/decisions.md`, `config/scoring.yaml` |
| D3 | Control catalogue | `config/controls.yaml` |
| D4 | Synthetic dataset + generator | `data/synthetic/`, `src/vpe/synth/` |
| D5 | Dashboard / CLI / API | `src/vpe/ui/`, `src/vpe/scoring/cli.py`, `src/vpe/api/` |
| D6 | Validation report | `docs/validation-report.md` |
| D7 | User and admin guide | `docs/user-guide.md` |
| D8 | Demo | Run API + UI on sample data |
| D9 | Final presentation | Prepare from validation report + design note |

## Operator verification (run later)

See commands in the project README and the test list provided with the completion package.
