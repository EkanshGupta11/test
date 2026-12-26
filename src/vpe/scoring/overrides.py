"""Override rules applied after scoring (spec 9.6). Each rule is a tested function."""

from __future__ import annotations

from typing import Any

from vpe.scoring.tiers import tier_at_least, tier_cap


def _as_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if v is None:
        return False
    if isinstance(v, (int, float)):
        return bool(v)
    return str(v).strip().lower() in {"1", "true", "yes", "y"}


def rule_kev_internet_exposed(
    tier: str, finding: dict[str, Any], asset: dict[str, Any]
) -> tuple[str, str | None]:
    """KEV = true AND asset internet-exposed -> Force P1."""
    if _as_bool(finding.get("kev")) and _as_bool(asset.get("internet_exposed")):
        return "P1", "kev_internet_exposed"
    return tier, None


def rule_kev_criticality_ge_4(
    tier: str, finding: dict[str, Any], asset: dict[str, Any]
) -> tuple[str, str | None]:
    """KEV = true AND criticality >= 4 -> Force at least P2."""
    crit = asset.get("criticality")
    try:
        crit_i = int(crit) if crit is not None else 0
    except (TypeError, ValueError):
        crit_i = 0
    if _as_bool(finding.get("kev")) and crit_i >= 4:
        return tier_at_least(tier, "P2"), "kev_criticality_ge_4"
    return tier, None


def rule_kev_ransomware_reachable(
    tier: str, finding: dict[str, Any], asset: dict[str, Any]
) -> tuple[str, str | None]:
    """KEV with ransomware use AND reachable from corporate IT -> Force at least P2."""
    if (
        _as_bool(finding.get("kev"))
        and _as_bool(finding.get("ransomware") or finding.get("known_ransomware"))
        and _as_bool(asset.get("reachable_from_corporate_it"))
    ):
        return tier_at_least(tier, "P2"), "kev_ransomware_reachable"
    return tier, None


def rule_high_cvss_low_epss_unexposed(
    tier: str, finding: dict[str, Any], asset: dict[str, Any]
) -> tuple[str, str | None]:
    """CVSS >= 9.0 AND EPSS < 0.01 AND asset not exposed -> Cap at P3."""
    try:
        cvss = float(finding.get("cvss_score") or 0)
    except (TypeError, ValueError):
        cvss = 0.0
    try:
        epss = float(finding.get("epss_score") or 1.0)
    except (TypeError, ValueError):
        epss = 1.0
    exposed = _as_bool(asset.get("internet_exposed")) or _as_bool(
        asset.get("remote_access_enabled")
    )
    zone = str(asset.get("network_zone") or asset.get("zone") or "").lower()
    if "internet" in zone or zone in {"dmz", "internet_edge"}:
        exposed = True
    if cvss >= 9.0 and epss < 0.01 and not exposed:
        return tier_cap(tier, "P3"), "high_cvss_low_epss_unexposed"
    return tier, None


def rule_safety_remote_exploit(
    tier: str, finding: dict[str, Any], asset: dict[str, Any]
) -> tuple[str, str | None]:
    """Safety impact AND remotely exploitable AND any exploit evidence -> Force at least P2."""
    safety = _as_bool(asset.get("safety_impact")) or _as_bool(asset.get("safety_critical"))
    av = str(finding.get("attack_vector") or finding.get("cvss_attack_vector") or "NETWORK").upper()
    remote = av in {"NETWORK", "ADJACENT_NETWORK", "ADJACENT"}
    exploit_evidence = _as_bool(finding.get("kev")) or (
        finding.get("epss_score") is not None and float(finding.get("epss_score") or 0) >= 0.1
    )
    if safety and remote and exploit_evidence:
        return tier_at_least(tier, "P2"), "safety_remote_exploit"
    return tier, None


def rule_ot_critical_corporate_reachable(
    tier: str, finding: dict[str, Any], asset: dict[str, Any]
) -> tuple[str, str | None]:
    """OT criticality >= 4 with corporate/vendor reachability -> at least P2 (planted S5)."""
    asset_class = str(asset.get("asset_class") or "").strip().upper()
    try:
        crit = int(float(asset.get("criticality") or 0))
    except (TypeError, ValueError):
        crit = 0
    reachable = _as_bool(asset.get("reachable_from_corporate_it")) or _as_bool(
        asset.get("remote_access_enabled")
    )
    if asset_class == "OT" and crit >= 4 and reachable:
        return tier_at_least(tier, "P2"), "ot_critical_corporate_reachable"
    return tier, None


RULE_FUNCTIONS = [
    rule_kev_internet_exposed,
    rule_kev_criticality_ge_4,
    rule_kev_ransomware_reachable,
    rule_high_cvss_low_epss_unexposed,
    rule_safety_remote_exploit,
    rule_ot_critical_corporate_reachable,
]


def apply_overrides(
    tier: str,
    finding: dict[str, Any],
    asset: dict[str, Any],
) -> tuple[str, list[str]]:
    """Apply all override rules; return final tier and list of fired rule IDs."""
    fired: list[str] = []
    current = tier
    for fn in RULE_FUNCTIONS:
        current, rule_id = fn(current, finding, asset)
        if rule_id:
            fired.append(rule_id)
    return current, fired
