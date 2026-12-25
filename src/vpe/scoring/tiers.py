"""Tier assignment from score thresholds (spec 9.7)."""

from __future__ import annotations

from typing import Any

from vpe.scoring.components import load_scoring_config

TIER_ORDER = ["P1", "P2", "P3", "P4"]
TIER_RANK = {t: i for i, t in enumerate(TIER_ORDER)}  # lower index = higher priority


def tier_from_score(score: float, cfg: dict[str, Any] | None = None) -> str:
    if cfg is None:
        cfg = load_scoring_config()
    tiers = cfg.get("tiers") or {}
    # Evaluate from highest priority
    for t in TIER_ORDER:
        info = tiers.get(t) or {}
        min_s = float(info.get("min_score", 0))
        if score >= min_s:
            return t
    return "P4"


def tier_at_least(current: str, minimum: str) -> str:
    """Return the higher-priority (lower index) of current and minimum."""
    if TIER_RANK.get(current, 99) <= TIER_RANK.get(minimum, 99):
        return current
    return minimum


def tier_cap(current: str, maximum: str) -> str:
    """Cap so tier is no higher priority than maximum (e.g. cap at P3)."""
    if TIER_RANK.get(current, 99) >= TIER_RANK.get(maximum, 99):
        return current
    return maximum


def tier_label(tier: str, cfg: dict[str, Any] | None = None) -> str:
    if cfg is None:
        cfg = load_scoring_config()
    return ((cfg.get("tiers") or {}).get(tier) or {}).get("label", tier)


def tier_action(tier: str, cfg: dict[str, Any] | None = None) -> str:
    if cfg is None:
        cfg = load_scoring_config()
    return ((cfg.get("tiers") or {}).get(tier) or {}).get("target_action", "")
