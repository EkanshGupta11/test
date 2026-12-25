"""Scoring component functions: severity, likelihood, criticality, exposure.

All functions are pure and unit-testable with hand-made numbers (Week 2).
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import yaml


def load_scoring_config(path: str | Path | None = None) -> dict[str, Any]:
    if path is None:
        # Prefer package-relative then cwd
        candidates = [
            Path(__file__).resolve().parents[3] / "config" / "scoring.yaml",
            Path("config/scoring.yaml"),
            Path(__file__).resolve().parents[2] / "config" / "scoring.yaml",
        ]
        for c in candidates:
            if c.exists():
                path = c
                break
        if path is None:
            raise FileNotFoundError("config/scoring.yaml not found")
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def severity(cvss_score: float | None) -> tuple[float, dict[str, Any]]:
    """S = CVSS / 10, clamped to [0, 1]."""
    flags: list[str] = []
    if cvss_score is None or (isinstance(cvss_score, float) and math.isnan(cvss_score)):
        flags.append("missing_cvss")
        return 0.0, {"input": None, "value": 0.0, "flags": flags}
    s = max(0.0, min(1.0, float(cvss_score) / 10.0))
    return s, {"input": float(cvss_score), "value": s, "flags": flags}


def _epss_fallback(cvss_score: float | None, cfg: dict[str, Any]) -> float:
    bands = cfg.get("epss_fallback_by_cvss_band", {})
    if cvss_score is None or (isinstance(cvss_score, float) and math.isnan(cvss_score)):
        return float(bands.get("4.0-6.9", 0.005))
    v = float(cvss_score)
    if v < 4.0:
        return float(bands.get("0-3.9", 0.001))
    if v < 7.0:
        return float(bands.get("4.0-6.9", 0.005))
    if v < 9.0:
        return float(bands.get("7.0-8.9", 0.02))
    return float(bands.get("9.0-10.0", 0.05))


def _transform_epss(raw: float, cfg: dict[str, Any]) -> float:
    """Apply non-linear transform so EPSS differentiates without inflating mass of low scores.

    Modes:
      - raw: use EPSS probability as-is
      - sqrt: square-root stretch (mild uplift of mid-low values)
      - log: strong log stretch (use carefully; tends to inflate)
      - percentile: treat input as already a 0-1 percentile
    """
    mode = (cfg.get("epss_transform") or "sqrt").lower()
    raw = max(0.0, min(1.0, float(raw)))
    if mode == "raw":
        return raw
    if mode == "percentile":
        return raw
    if mode == "sqrt":
        return raw**0.5
    # log
    eps = float(cfg.get("epss_log_epsilon", 0.0001))
    log_val = math.log10(max(raw, eps) + eps)
    log_min = math.log10(eps + eps)
    log_max = math.log10(1.0 + eps)
    if log_max == log_min:
        return raw
    return max(0.0, min(1.0, (log_val - log_min) / (log_max - log_min)))


def likelihood(
    epss_score: float | None,
    kev: bool = False,
    ransomware: bool = False,
    cvss_score: float | None = None,
    epss_percentile: float | None = None,
    cfg: dict[str, Any] | None = None,
) -> tuple[float, dict[str, Any]]:
    """L combines EPSS + KEV floors (spec 9.3)."""
    if cfg is None:
        cfg = load_scoring_config()
    flags: list[str] = []
    meta: dict[str, Any] = {}

    if epss_score is None or (isinstance(epss_score, float) and math.isnan(epss_score)):
        flags.append("low_data_confidence")
        flags.append("epss_fallback")
        raw = _epss_fallback(cvss_score, cfg)
        meta["epss_source"] = "fallback"
    else:
        raw = float(epss_score)
        meta["epss_source"] = "feed"

    mode = (cfg.get("epss_transform") or "log").lower()
    if (
        mode == "percentile"
        and epss_percentile is not None
        and not (isinstance(epss_percentile, float) and math.isnan(epss_percentile))
    ):
        transformed = max(0.0, min(1.0, float(epss_percentile)))
        meta["transform"] = "percentile"
    else:
        transformed = _transform_epss(raw, cfg)
        meta["transform"] = mode

    L = transformed
    if kev:
        floor = float(cfg.get("kev_floor", 0.90))
        L = max(L, floor)
        meta["kev_floor_applied"] = floor
    if ransomware:
        L = float(cfg.get("kev_ransomware", 1.00))
        meta["ransomware"] = True

    L = max(0.0, min(1.0, L))
    return L, {
        "input_epss": None if epss_score is None else float(epss_score),
        "input_epss_percentile": epss_percentile,
        "raw_used": raw,
        "value": L,
        "kev": bool(kev),
        "ransomware": bool(ransomware),
        "flags": flags,
        **meta,
    }


def criticality(
    level: int | float | None,
    safety_impact: bool = False,
    cfg: dict[str, Any] | None = None,
) -> tuple[float, dict[str, Any]]:
    """C from criticality 1..5 map + safety uplift (spec 9.2)."""
    if cfg is None:
        cfg = load_scoring_config()
    flags: list[str] = []
    cmap = {int(k): float(v) for k, v in (cfg.get("criticality_map") or {}).items()}
    default_level = int(cfg.get("default_criticality", 3))
    uplift = float(cfg.get("safety_impact_uplift", 0.15))

    if level is None or (isinstance(level, float) and math.isnan(level)):
        level = default_level
        flags.append("defaulted_criticality")
    level_i = int(level)
    level_i = max(1, min(5, level_i))
    C = cmap.get(level_i, 0.6)
    if safety_impact:
        C = min(1.0, C + uplift)
        flags.append("safety_uplift")
    return C, {
        "input_level": level_i,
        "safety_impact": bool(safety_impact),
        "value": C,
        "flags": flags,
    }


def _normalise_zone(zone: str | None) -> str:
    if not zone:
        return "default"
    z = str(zone).strip().lower().replace(" ", "_").replace("-", "_")
    # common aliases
    aliases = {
        "internet": "internet_facing",
        "internetfacing": "internet_facing",
        "internet_edge": "internet_edge",
        "dmz": "dmz",
        "corporate_it": "corporate",
        "corporate": "corporate",
        "data_centre": "data_centre",
        "datacentre": "data_centre",
        "operations_zone": "operations_zone",
        "supervisory_zone": "supervisory_zone",
        "ot_supervisory": "supervisory_zone",
        "control_zone": "control_zone",
        "field_control": "control_zone",
        "safety_zone": "safety_zone",
        "air_gapped": "air_gapped",
        "airgapped": "air_gapped",
        "site_business_zone": "site_business_zone",
    }
    return aliases.get(z, z)


def exposure(
    network_zone: str | None = None,
    internet_exposed: bool | None = None,
    reachable_from_corporate_it: bool | None = None,
    remote_access_enabled: bool | None = None,
    attack_vector: str | None = None,
    cfg: dict[str, Any] | None = None,
) -> tuple[float, dict[str, Any]]:
    """E from zone + exposure flags + optional attack-vector modifier (spec 9.4)."""
    if cfg is None:
        cfg = load_scoring_config()
    flags: list[str] = []
    emap = cfg.get("exposure_map") or {}
    av_mod = cfg.get("attack_vector_modifiers") or {}

    # Highest applicable exposure wins (fail-safe)
    candidates: list[tuple[str, float]] = []

    if internet_exposed is True:
        candidates.append(("internet_exposed", float(emap.get("internet_facing", 1.0))))
    if remote_access_enabled is True:
        candidates.append(("remote_access", float(emap.get("remote_access_from_outside", 0.85))))

    zone_key = _normalise_zone(network_zone)
    if zone_key in emap:
        candidates.append((f"zone:{zone_key}", float(emap[zone_key])))
    elif network_zone:
        # unknown zone -> default
        candidates.append(("zone:unknown", float(emap.get("default", 0.50))))
        flags.append("unknown_zone")
    else:
        flags.append("defaulted_exposure")
        candidates.append(("default", float(emap.get("default", 0.50))))

    if not candidates:
        candidates.append(("fallback", float(emap.get("default", 0.50))))
        flags.append("defaulted_exposure")

    # pick max exposure (more exposed)
    source, E = max(candidates, key=lambda x: x[1])

    # attack vector modifier
    av = (attack_vector or "NETWORK").upper().replace(" ", "_")
    modifier = float(av_mod.get(av, 1.0))
    E = max(0.0, min(1.0, E * modifier))

    return E, {
        "network_zone": network_zone,
        "internet_exposed": internet_exposed,
        "reachable_from_corporate_it": reachable_from_corporate_it,
        "remote_access_enabled": remote_access_enabled,
        "attack_vector": av,
        "source": source,
        "modifier": modifier,
        "value": E,
        "flags": flags,
    }
