"""Residual risk after applying recommended controls (FR-4.3)."""

from __future__ import annotations

from typing import Any


def apply_reduction(
    score: float,
    S: float,
    L: float,
    C: float,
    E: float,
    reduction_factor: float,
    weights: dict[str, float] | None = None,
    apply_to: str = "exposure",
) -> dict[str, Any]:
    """
    Apply reduction primarily to exposure (or likelihood), then recompute score.
    reduction_factor is the fraction of that component removed (0..1).
    """
    w = weights or {
        "severity": 0.20,
        "likelihood": 0.35,
        "criticality": 0.25,
        "exposure": 0.20,
    }
    factor = max(0.0, min(1.0, float(reduction_factor)))
    new_S, new_L, new_C, new_E = S, L, C, E
    if apply_to == "likelihood":
        new_L = L * (1.0 - factor)
    else:
        new_E = E * (1.0 - factor)

    new_score = 100.0 * (
        w["severity"] * new_S
        + w["likelihood"] * new_L
        + w["criticality"] * new_C
        + w["exposure"] * new_E
    )
    new_score = max(0.0, min(100.0, round(new_score, 4)))
    return {
        "original_score": score,
        "residual_score": new_score,
        "score_reduction": round(score - new_score, 4),
        "components_after": {"S": new_S, "L": new_L, "C": new_C, "E": new_E},
        "applied_to": apply_to,
        "reduction_factor": factor,
    }


def residual_for_recommendation(
    scored_row: dict[str, Any],
    control: dict[str, Any],
) -> dict[str, Any]:
    return apply_reduction(
        score=float(scored_row.get("score") or 0),
        S=float(scored_row.get("S") or 0),
        L=float(scored_row.get("L") or 0),
        C=float(scored_row.get("C") or 0),
        E=float(scored_row.get("E") or 0),
        reduction_factor=float(control.get("risk_reduction_factor") or 0.1),
    )
