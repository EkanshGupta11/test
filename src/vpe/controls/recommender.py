"""Compensating-control recommender (spec Section 10, FR-4.x, FR-6.x)."""

from __future__ import annotations

from typing import Any

from vpe.controls.catalogue import all_controls


def _norm(s: Any) -> str:
    return str(s or "").strip().lower()


def _overlap(a: list[str] | None, b: list[str] | None) -> bool:
    if not a or not b:
        return True  # empty tags = broadly applicable
    sa = {_norm(x) for x in a}
    sb = {_norm(x) for x in b}
    return bool(sa & sb)


def remediation_path(
    asset: dict[str, Any],
    tier: str,
) -> str:
    """Decide: Patch now | Patch at next window | Mitigate | Accept."""
    patchable = str(asset.get("patchable") or "").strip()
    feasible = asset.get("patching_feasible")
    if feasible is False:
        return "Mitigate"
    if patchable in {"No (end-of-life)", "No"}:
        return "Mitigate"
    if patchable == "Only at planned outage":
        if tier in {"P1", "P2"}:
            return "Mitigate"  # interim controls until window
        return "Patch at next window"
    if patchable == "Needs vendor approval":
        if tier == "P1":
            return "Mitigate"
        return "Patch at next window"
    # Yes / unknown
    if tier == "P1":
        return "Patch now"
    if tier == "P2":
        return "Patch now"
    if tier == "P3":
        return "Patch at next window"
    return "Accept"


def recommend_controls(
    finding: dict[str, Any],
    asset: dict[str, Any],
    existing_controls: list[str] | None = None,
    top_n: int = 3,
    catalogue: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Match controls by tags, drop already present, rank by reduction/(effort*op_risk)."""
    if catalogue is None:
        catalogue = all_controls()
    existing = {_norm(x) for x in (existing_controls or [])}
    # also match by id fragments in existing_controls names
    existing_ids = set(existing)

    asset_type = asset.get("asset_type") or "other"
    asset_class = asset.get("asset_class") or "IT"
    attack_vector = finding.get("attack_vector") or finding.get("cvss_attack_vector") or "NETWORK"
    finding.get("service")

    candidates: list[dict[str, Any]] = []
    for ctrl in catalogue:
        # already present?
        cid = _norm(ctrl.get("id"))
        cname = _norm(ctrl.get("name"))
        if cid in existing_ids or cname in existing_ids:
            continue
        if any(cid in e or cname in e for e in existing_ids):
            continue

        # applicability
        types = ctrl.get("applicable_asset_types") or []
        classes = ctrl.get("applicable_asset_classes") or []
        if types and asset_type not in types and "other" not in types:
            # soft match: still allow if class matches
            if classes and asset_class not in classes:
                continue
        if classes and asset_class not in classes:
            continue

        avs = ctrl.get("attack_vectors") or []
        if avs and attack_vector:
            if not _overlap(avs, [attack_vector]):
                # still allow process/resilience controls with empty AV
                if avs:
                    continue

        # value score
        reduction = float(ctrl.get("risk_reduction_factor") or 0.1)
        effort = max(1, int(ctrl.get("effort") or 1))
        op_risk = max(1, int(ctrl.get("operational_risk") or 1))
        value = reduction / (effort * op_risk)

        candidates.append(
            {
                "id": ctrl.get("id"),
                "name": ctrl.get("name"),
                "description": ctrl.get("description"),
                "category": ctrl.get("category"),
                "effort": effort,
                "operational_risk": op_risk,
                "risk_reduction_factor": reduction,
                "value_score": round(value, 4),
                "owner_role": ctrl.get("owner_role"),
                "cautions": ctrl.get("cautions"),
                "framework_refs": ctrl.get("framework_refs") or [],
                "why": (
                    f"Matches asset type {asset_type} / class {asset_class}; "
                    f"reduces risk by ~{int(reduction * 100)}% relative to exposure/likelihood."
                ),
            }
        )

    candidates.sort(key=lambda x: (-x["value_score"], x["effort"], x["id"]))
    return candidates[:top_n]


def group_controls_across_findings(
    recommendations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Group by control ID so one action can close many findings (FR-6.3)."""
    from collections import defaultdict

    by_id: dict[str, dict[str, Any]] = {}
    findings_by: dict[str, list[str]] = defaultdict(list)
    for rec in recommendations:
        cid = rec.get("control_id") or rec.get("id")
        fid = rec.get("finding_id")
        if not cid:
            continue
        if cid not in by_id:
            by_id[cid] = {
                "control_id": cid,
                "name": rec.get("name"),
                "category": rec.get("category"),
                "finding_count": 0,
                "finding_ids": [],
            }
        by_id[cid]["finding_count"] += 1
        if fid:
            by_id[cid]["finding_ids"].append(fid)
            findings_by[cid].append(fid)
    ranked = sorted(by_id.values(), key=lambda x: -x["finding_count"])
    return ranked
