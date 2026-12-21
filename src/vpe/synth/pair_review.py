import ast
import csv
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path

import yaml

from vpe.ingest.schemas import Asset
from vpe.synth.findings import build_findings

BASE = Path("data/synthetic")


def read_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path, rows):
    if not rows:
        raise RuntimeError(f"Refusing to write empty review file: {path}")

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def norm(value):
    return "".join(char.lower() for char in str(value or "") if char.isalnum())


def parse_asset_row(row):
    data = dict(row)

    nullable_fields = (
        "criticality",
        "criticality_score",
        "criticality_level",
        "exposure_score",
        "next_maintenance_window",
        "web_ui_enabled",
        "web_ui_security_smu_installed",
        "mod_rewrite_enabled",
        "unsafe_rewrite_rules_present",
    )

    for field in nullable_fields:
        value = data.get(field)
        if isinstance(value, str) and value.strip().casefold() in {"", "none", "null"}:
            data[field] = None

    boolean_fields = (
        "safety_impact",
        "safety_critical",
        "internet_exposed",
        "reachable_from_corporate_it",
        "remote_access_enabled",
        "web_ui_enabled",
        "web_ui_security_smu_installed",
        "mod_rewrite_enabled",
        "unsafe_rewrite_rules_present",
        "patching_feasible",
    )

    for field in boolean_fields:
        value = data.get(field)
        if isinstance(value, str):
            if value.strip().casefold() in {"true", "1", "yes"}:
                data[field] = True
            elif value.strip().casefold() in {"false", "0", "no"}:
                data[field] = False
            elif not value.strip():
                data[field] = None

    for field in ("criticality", "criticality_level", "purdue_level"):
        value = data.get(field)
        if isinstance(value, str) and value.strip():
            data[field] = int(value)

    for field in ("criticality_score", "exposure_score"):
        value = data.get(field)
        if isinstance(value, str) and value.strip():
            data[field] = float(value)

    value = data.get("next_maintenance_window")
    if isinstance(value, str) and value.strip():
        data["next_maintenance_window"] = date.fromisoformat(value[:10])

    controls = data.get("existing_controls")
    if isinstance(controls, str):
        data["existing_controls"] = ast.literal_eval(controls) if controls.strip() else []

    return Asset.model_validate(data)


def as_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


assets = read_csv(BASE / "assets.csv")
findings = read_csv(BASE / "findings.csv")
enrichment_rows = read_csv(BASE / "cve_enrichment.csv")
truth = read_csv(BASE / "ground_truth.csv")
mapping_review = read_csv(BASE / "mapping_review.csv")
package_inventory = read_csv(BASE / "ubuntu_package_inventory.csv")

asset_by_id = {row["asset_id"]: row for row in assets}
intel = {row["cve_id"]: row for row in enrichment_rows}

workload_role_by_asset = {
    row["asset_id"]: row.get("workload_role", "") for row in package_inventory
}

curated_config = yaml.safe_load(
    Path("config/curated_product_cve_map.yaml").read_text(encoding="utf-8")
)

curated_models = [parse_asset_row(row) for row in assets]

# Critical: do not include scenario_cves in the product-family lookup count.
curated_findings = build_findings(
    curated_models,
    Path("config/curated_product_cve_map.yaml"),
    include_manual=False,
    include_scenarios=False,
)

curated_pairs = {(row.asset_id, row.cve_id) for row in curated_findings}

final_pairs = {(row["asset_id"], row["cve_id"]) for row in findings}

oval_pairs = {
    (row["asset_id"], row["cve_id"])
    for row in findings
    if "Canonical Ubuntu CVE OVAL" in (row.get("proof") or "")
}

scenario_pairs = set()
for scenario in truth:
    if scenario["asset_id"] == "ALL":
        scenario_pairs.update(pair for pair in final_pairs if pair[1] == scenario["cve_id"])
    else:
        scenario_pairs.add((scenario["asset_id"], scenario["cve_id"]))

curated_intersection = final_pairs & curated_pairs
oval_intersection = final_pairs & oval_pairs
scenario_intersection = final_pairs & scenario_pairs
both_intersection = curated_pairs & oval_pairs & final_pairs

unclassified = final_pairs - curated_pairs - oval_pairs - scenario_pairs

mapping_by_family = {
    (norm(family["vendor"]), norm(family["product"])): family.get("mappings", [])
    for family in curated_config.get("product_families", [])
}

truth_by_cve = {}
for row in truth:
    truth_by_cve.setdefault(row["cve_id"], []).append(row)

# ---------- Actual finding-pair review ----------

pair_review = []

for finding in findings:
    asset = asset_by_id[finding["asset_id"]]
    metadata = intel.get(finding["cve_id"], {})
    pair = (finding["asset_id"], finding["cve_id"])

    proof = finding.get("proof") or ""
    is_oval = pair in oval_pairs
    is_curated = pair in curated_pairs
    is_scenario = pair in scenario_pairs

    family_key = (norm(asset.get("vendor")), norm(asset.get("product")))
    relevant_rules = [
        rule
        for rule in mapping_by_family.get(family_key, [])
        if str(rule.get("cve_id", "")).upper() == finding["cve_id"].upper()
    ]

    if is_oval and is_curated:
        source = "curated_lookup_and_ubuntu_oval"
    elif is_oval:
        source = "canonical_ubuntu_oval_package_rule"
    elif is_curated:
        source = "hand_curated_product_family_lookup"
    elif is_scenario:
        source = "planted_scenario"
    else:
        source = "unclassified_requires_review"

    scenario_ids = [
        row["scenario_id"]
        for row in truth_by_cve.get(finding["cve_id"], [])
        if row["asset_id"] in {finding["asset_id"], "ALL"}
    ]

    package_match = re.search(
        r"release=([^;]+);\s*package=([^;]+);\s*installed=([^;]+);\s*fixed=([^;]+)",
        proof,
    )

    pair_review.append(
        {
            "finding_id": finding.get("finding_id"),
            "asset_id": finding["asset_id"],
            "asset_class": asset.get("asset_class"),
            "asset_type": asset.get("asset_type"),
            "sector": asset.get("sector"),
            "site": asset.get("site_name"),
            "vendor": asset.get("vendor"),
            "product": asset.get("product"),
            "product_version": asset.get("product_version"),
            "network_zone": asset.get("network_zone"),
            "criticality": asset.get("criticality"),
            "safety_impact": asset.get("safety_impact"),
            "internet_exposed": asset.get("internet_exposed"),
            "patchable": asset.get("patchable"),
            "cve_id": finding["cve_id"],
            "published_date": metadata.get("published_date"),
            "cvss_score": metadata.get("cvss_score"),
            "epss_score": metadata.get("epss_score"),
            "kev": metadata.get("kev"),
            "mapping_source": source,
            "curated_lookup_match": is_curated,
            "ubuntu_oval_match": is_oval,
            "planted_scenario_pair": is_scenario,
            "ubuntu_workload_role": workload_role_by_asset.get(finding["asset_id"], ""),
            "oval_release": package_match.group(1) if package_match else "",
            "oval_binary_package": package_match.group(2) if package_match else "",
            "synthetic_installed_version": package_match.group(3) if package_match else "",
            "oval_fixed_version": package_match.group(4) if package_match else "",
            "curated_mapping_evidence": json.dumps(relevant_rules, sort_keys=True, default=str),
            "scenario_ids": "|".join(scenario_ids),
            "proof": proof,
            "review_status": (
                "REVIEW_SYNTHETIC_PACKAGE_PRESENCE_AND_VERSION"
                if is_oval
                else "REVIEW_EXPLICIT_MAPPING_AND_CONDITIONS"
                if is_curated
                else "PLANTED_SCENARIO"
                if is_scenario
                else "REVIEW_UNCLASSIFIED_PAIR"
            ),
            "reviewer": "",
            "review_notes": "",
        }
    )

write_csv(BASE / "finding_pair_review.csv", pair_review)

# ---------- CPE candidate-to-asset pair review ----------

candidate_pairs = {}

for mapping in mapping_review:
    vendor = mapping.get("vendor", "")
    product = mapping.get("product", "")
    version = mapping.get("affected_version", "")
    cve_id = mapping.get("cve_id", "")

    for asset in assets:
        if norm(asset.get("vendor")) != norm(vendor):
            continue
        if norm(asset.get("product")) != norm(product):
            continue
        if str(asset.get("product_version", "")) != str(version):
            continue

        pair = (asset["asset_id"], cve_id)
        is_canonical = norm(vendor) == "canonical"

        if is_canonical:
            status = (
                "OVAL_PACKAGE_FINDING_PRESENT"
                if pair in oval_pairs
                else "PACKAGE_LEVEL_EVIDENCE_NOT_PRESENT"
            )
        elif pair in curated_pairs:
            status = "EXPLICIT_CURATED_FINDING_PRESENT"
        else:
            status = "PENDING_MANUAL_ADVISORY_REVIEW"

        candidate_pairs[pair] = {
            "asset_id": asset["asset_id"],
            "vendor": vendor,
            "product": product,
            "asset_version": version,
            "cve_id": cve_id,
            "mapping_method": mapping.get("mapping_method"),
            "review_signal": mapping.get("review_signal"),
            "nvd_matching_criteria": mapping.get("nvd_matching_criteria"),
            "nvd_matched_cpe_names": mapping.get("nvd_matched_cpe_names"),
            "published_date": mapping.get("published_date"),
            "cvss_score": mapping.get("cvss_score"),
            "production_finding_exists": pair in final_pairs,
            "ubuntu_oval_finding_exists": pair in oval_pairs,
            "curated_lookup_match": pair in curated_pairs,
            "review_status": status,
            "manual_decision": mapping.get("manual_decision", ""),
            "reviewer": mapping.get("reviewer", ""),
            "review_notes": mapping.get("review_notes", ""),
        }

write_csv(
    BASE / "cpe_candidate_pair_review.csv",
    list(candidate_pairs.values()),
)

# ---------- Threat-intelligence intersection with actual findings ----------

finding_cves = {row["cve_id"] for row in findings}
finding_intel = [intel[cve_id] for cve_id in finding_cves if cve_id in intel]

kev_cves = {row["cve_id"] for row in finding_intel if str(row.get("kev", "")).casefold() == "true"}

high_low = set()
medium_high = set()
old_cves = set()
recent_cves = set()

for row in finding_intel:
    cvss = as_float(row.get("cvss_score"))
    epss = as_float(row.get("epss_score"))

    try:
        published = date.fromisoformat(row["published_date"][:10])
    except (KeyError, TypeError, ValueError):
        published = None

    if cvss is not None and epss is not None:
        if cvss >= 9.0 and epss < 0.01:
            high_low.add(row["cve_id"])
        if 6.0 <= cvss < 7.0 and epss >= 0.10:
            medium_high.add(row["cve_id"])

    if published:
        if published < date(2015, 1, 1):
            old_cves.add(row["cve_id"])
        if published >= date(2024, 1, 1):
            recent_cves.add(row["cve_id"])

candidate_pair_set = set(candidate_pairs)
source_counts = Counter(row["mapping_source"] for row in pair_review)

report = {
    "final_findings": len(final_pairs),
    "final_unique_cves": len(finding_cves),
    "curated_lookup_generated_pairs": len(curated_pairs),
    "final_findings_intersecting_curated_lookup": len(curated_intersection),
    "final_findings_with_ubuntu_oval_evidence": len(oval_intersection),
    "pairs_in_both_curated_and_oval_sets": len(both_intersection),
    "planted_scenario_pairs": len(scenario_intersection),
    "final_findings_without_curated_oval_or_scenario_classification": len(unclassified),
    "cpe_candidate_asset_pairs": len(candidate_pairs),
    "cpe_candidate_pairs_intersecting_final_findings": len(candidate_pair_set & final_pairs),
    "cpe_candidate_pairs_intersecting_oval_findings": len(candidate_pair_set & oval_pairs),
    "cpe_candidate_pairs_intersecting_curated_findings": len(candidate_pair_set & curated_pairs),
    "cpe_candidates_pending_manual_review": sum(
        row["review_status"] == "PENDING_MANUAL_ADVISORY_REVIEW" for row in candidate_pairs.values()
    ),
    "cpe_candidates_requiring_package_evidence": sum(
        row["review_status"] == "PACKAGE_LEVEL_EVIDENCE_NOT_PRESENT"
        for row in candidate_pairs.values()
    ),
    "finding_pair_source_counts": dict(source_counts),
    "threat_intelligence_intersection": {
        "kev_cves_in_findings": len(kev_cves),
        "high_cvss_low_epss_cves_in_findings": len(high_low),
        "medium_cvss_high_epss_cves_in_findings": len(medium_high),
        "old_published_before_2015_cves_in_findings": len(old_cves),
        "recent_published_2024_onward_cves_in_findings": len(recent_cves),
        "published_date_coverage_in_findings": sum(
            bool(row.get("published_date")) for row in finding_intel
        ),
    },
    "scenario_cves": {row["scenario_id"]: row["cve_id"] for row in truth},
}

(BASE / "finding_intersection_report.json").write_text(
    json.dumps(report, indent=2, sort_keys=True),
    encoding="utf-8",
)

print("=== FINDING / LOOKUP INTERSECTION ===")
print(json.dumps(report, indent=2))
print("\nCreated:")
print(BASE / "finding_pair_review.csv")
print(BASE / "cpe_candidate_pair_review.csv")
print(BASE / "finding_intersection_report.json")
