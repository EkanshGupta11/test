import csv
from hashlib import sha256
from pathlib import Path

from vpe.synth.assets import generate_assets
from vpe.synth.findings import build_findings
from vpe.synth.ubuntu_oval import (
    build_ubuntu_package_findings,
    load_ubuntu_oval_rules,
    write_package_inventory,
)

ASSET_PATH = Path("data/synthetic/assets.csv")
FINDING_PATH = Path("data/synthetic/findings.csv")
GROUND_TRUTH_PATH = Path("data/synthetic/ground_truth.csv")
MAPPING_PATH = Path("config/product_cve_map.yaml")

SCENARIO_7_CVE = "CVE-2024-38474"


def read_csv(path):
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def write_csv(path, rows):
    if not rows:
        raise RuntimeError(f"Refusing to write empty CSV: {path}")

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def asset_profile(asset):
    return asset.asset_name.split()[0] if asset.asset_name else ""


def select_asset(assets, description, predicate):
    matches = sorted(
        (asset for asset in assets if predicate(asset)),
        key=lambda asset: asset.asset_id,
    )
    if not matches:
        raise RuntimeError(f"No asset found for scenario: {description}")
    return matches[0]


def update_asset(assets, asset_id, updates):
    from datetime import date, timedelta
    from hashlib import sha256

    for index, asset in enumerate(assets):
        if asset.asset_id != asset_id:
            continue

        updates = dict(updates)

        if "zone" in updates:
            updates["network_zone"] = updates["zone"]
        if "network_zone" in updates:
            updates["zone"] = updates["network_zone"]

        if "safety_critical" in updates:
            updates["safety_impact"] = updates["safety_critical"]
        if "safety_impact" in updates:
            updates["safety_critical"] = updates["safety_impact"]

        if "criticality_level" in updates:
            updates["criticality"] = updates["criticality_level"]
        if "criticality" in updates:
            updates["criticality_level"] = updates["criticality"]

        if "patching_feasible" in updates:
            if updates["patching_feasible"] is True:
                updates["patchable"] = "Yes"
            elif updates["patching_feasible"] is False:
                window = str(
                    updates.get("maintenance_window", asset.maintenance_window or "")
                ).casefold()
                if "planned" in window or "outage" in window or "annual" in window:
                    updates["patchable"] = "Only at planned outage"
                else:
                    updates["patchable"] = "Needs vendor approval"

        if asset.asset_class == "OT":
            digest = sha256(asset_id.encode("utf-8")).digest()
            updates.setdefault(
                "next_maintenance_window",
                date(2027, 1, 1) + timedelta(days=int.from_bytes(digest[:4], "big") % 365),
            )

        assets[index] = asset.model_copy(update=updates)
        return assets[index]

    raise RuntimeError(f"Asset not found: {asset_id}")


def find_threat_scenario_candidates(assets, existing_rows, enrichment):
    """Select scenario 2 using the frozen NVD, EPSS and KEV snapshot."""
    cve_ids = sorted({row["cve_id"] for row in existing_rows})
    print(f"Using saved threat-intelligence snapshot for {len(cve_ids)} CVEs.")

    asset_by_id = {asset.asset_id: asset for asset in assets}
    pairs = []

    for row in existing_rows:
        asset = asset_by_id.get(row["asset_id"])

        if asset is None or asset.asset_class != "IT":
            continue

        # CVE-2026-44631 is an Apache HTTP Server vulnerability.
        if asset.vendor != "Apache" or asset.product != "HTTP Server":
            continue

        if asset.product_version not in {"2.4.55", "2.4.58"}:
            continue

        record = enrichment.get(row["cve_id"])

        if not record:
            continue

        if str(record.get("nvd_available", "")).casefold() != "true":
            continue

        try:
            cvss = float(record["cvss_score"])
            probability = float(record["epss_score"])
        except (KeyError, TypeError, ValueError):
            continue

        pairs.append(
            {
                "asset": asset,
                "cve_id": row["cve_id"],
                "cvss": cvss,
                "epss": probability,
                "kev": str(record.get("kev", "")).casefold() == "true",
            }
        )

    scenario_2 = [
        item
        for item in pairs
        if item["cvss"] == 9.8
        and item["epss"] <= 0.01
        and not item["kev"]
        and "Server" in (item["asset"].product or "")
    ]

    if not scenario_2:
        raise RuntimeError(
            "No saved server finding meets scenario 2 (CVSS 9.8, EPSS <= 0.01, not KEV)."
        )

    scenario_2.sort(key=lambda item: (item["epss"], item["cve_id"]))
    selected_2 = scenario_2[0]

    print(
        "Scenario 2 candidate:",
        selected_2["cve_id"],
        "CVSS",
        selected_2["cvss"],
        "EPSS",
        selected_2["epss"],
    )

    return selected_2


def main():
    enrichment_path = Path("data/synthetic/cve_enrichment.csv")

    if not enrichment_path.exists():
        raise FileNotFoundError(f"Saved threat-intelligence snapshot is missing: {enrichment_path}")

    # Generate the deterministic asset inventory.
    assets = generate_assets(
        Path("config/synthetic.yaml"),
        ASSET_PATH,
    )

    # Scenario 7: deliberately plant the vulnerable Apache configuration
    # across 120 assets so the same CVE affects at least 100 systems.
    apache_assets = [
        asset
        for asset in assets
        if asset.asset_class == "IT"
        and "apache" in f"{asset.vendor} {asset.product}".casefold()
        and "http" in f"{asset.vendor} {asset.product}".casefold()
        and str(asset.product_version) in {"2.4.55", "2.4.58"}
    ]

    if len(apache_assets) < 100:
        raise RuntimeError(
            f"Scenario 7 requires at least 100 eligible Apache assets; found {len(apache_assets)}."
        )

    scenario7_target_ids = {
        asset.asset_id for asset in sorted(apache_assets, key=lambda item: item.asset_id)[:120]
    }

    # Explicitly set the applicability conditions on exactly 120 hosts.
    for asset in apache_assets:
        is_scenario7_target = asset.asset_id in scenario7_target_ids
        asset.mod_rewrite_enabled = is_scenario7_target
        asset.unsafe_rewrite_rules_present = is_scenario7_target

    print(f"Scenario 7 planted Apache configurations: {len(scenario7_target_ids)} assets")

    # Build findings after planting the scenario configuration.
    enrichment_rows = read_csv(enrichment_path)
    enrichment = {row["cve_id"]: row for row in enrichment_rows}
    target_cves = set(enrichment)

    ubuntu_rules = load_ubuntu_oval_rules(
        target_cves,
        Path("data/cache/ubuntu_oval"),
        Path("data/synthetic/ubuntu_oval_rules.json"),
    )

    inventory_path = Path("data/synthetic/ubuntu_package_inventory.csv")
    inventory_rows = write_package_inventory(
        assets,
        ubuntu_rules,
        inventory_path,
    )

    base_findings = build_findings(
        assets,
        Path("config/curated_product_cve_map.yaml"),
        include_manual=False,
    )
    curated_findings_count = len(base_findings)

    ubuntu_findings = build_ubuntu_package_findings(
        assets,
        ubuntu_rules,
        inventory_path,
        existing_findings=base_findings,
        first_finding_number=len(base_findings) + 1,
    )
    base_findings.extend(ubuntu_findings)

    existing_rows = [item.model_dump(mode="json") for item in base_findings]

    print(f"Curated/manual findings: {curated_findings_count:,}")
    print(f"Ubuntu OVAL rules: {len(ubuntu_rules):,}")
    print(f"Ubuntu package inventory rows: {len(inventory_rows):,}")
    print(f"Combined validated findings: {len(existing_rows):,}")

    if len(existing_rows) < 20_000:
        raise RuntimeError(
            f"Only {len(existing_rows):,} validated asset-CVE pairs were generated. "
            "The Week 3 minimum is 20,000."
        )

    selected_2 = find_threat_scenario_candidates(
        assets,
        existing_rows,
        enrichment,
    )

    ground_truth = []

    # Scenario 1: KEV on an internet-facing Cisco IOS XE gateway.
    s1 = select_asset(
        assets,
        "internet-facing Cisco IOS XE gateway",
        lambda a: a.vendor == "Cisco" and a.product == "IOS XE" and a.asset_class == "IT",
    )
    s1 = update_asset(
        assets,
        s1.asset_id,
        {
            "internet_exposed": True,
            "remote_access_enabled": True,
            "web_ui_enabled": True,
            "web_ui_security_smu_installed": False,
            "product_version": "17.6.5",
            "asset_type": "Gateway",
            "criticality_score": 0.95,
            "criticality_level": 5,
            "exposure_score": 1.0,
        },
    )
    ground_truth.append(
        {
            "scenario_id": "S1",
            "scenario_name": "Internet-facing KEV gateway",
            "asset_id": s1.asset_id,
            "cve_id": "CVE-2023-20198",
            "expected_tier": "P1",
            "expected_action": "Patch immediately",
            "notes": (
                "Cisco IOS XE 17.6.5 gateway; Web UI enabled; "
                "security SMU not installed; KEV-listed vulnerability."
            ),
        }
    )

    # Scenario 2: critical CVSS, low EPSS, isolated low-criticality host.
    s2 = update_asset(
        assets,
        selected_2["asset"].asset_id,
        {
            "internet_exposed": False,
            "reachable_from_corporate_it": False,
            "remote_access_enabled": False,
            "zone": "air_gapped",
            "criticality_score": 0.10,
            "criticality_level": 1,
            "exposure_score": 0.05,
        },
    )
    ground_truth.append(
        {
            "scenario_id": "S2",
            "scenario_name": "High CVSS but very low EPSS",
            "asset_id": s2.asset_id,
            "cve_id": selected_2["cve_id"],
            "expected_tier": "Lower than CVSS-only baseline",
            "expected_action": "Deprioritise relative to CVSS-only ranking",
            "notes": (
                f"CVSS {selected_2['cvss']}; EPSS {selected_2['epss']}; "
                "air-gapped, isolated low-criticality host."
            ),
        }
    )

    # Scenario 3: real KEV CVE on a critical Exchange Server.
    s3 = select_asset(
        assets,
        "Microsoft Windows Server 2019 for Exchange Server conversion",
        lambda a: (
            a.vendor == "Microsoft"
            and a.product == "Windows Server"
            and a.product_version == "2019"
            and a.asset_class == "IT"
            and a.asset_id != s2.asset_id
        ),
    )

    s3 = update_asset(
        assets,
        s3.asset_id,
        {
            "asset_name": f"Exchange Server {s3.asset_id}",
            "vendor": "Microsoft",
            "product": "Exchange Server",
            "product_version": "2019",
            "operating_system": "Windows Server 2019",
            "criticality_score": 1.0,
            "criticality_level": 5,
            "exposure_score": 0.95,
            "internet_exposed": True,
            "reachable_from_corporate_it": True,
            "remote_access_enabled": True,
            "patching_feasible": True,
        },
    )

    # The previous Windows Server findings no longer apply to this
    # transformed Exchange Server asset.
    existing_rows = [row for row in existing_rows if row["asset_id"] != s3.asset_id]

    # Validate scenario 3 using the frozen threat-intelligence snapshot.
    scenario_3_cve_id = "CVE-2026-42897"
    scenario_3_record = enrichment.get(scenario_3_cve_id)

    if not scenario_3_record:
        raise RuntimeError(f"{scenario_3_cve_id} is missing from the saved snapshot.")

    if str(scenario_3_record.get("nvd_available", "")).casefold() != "true":
        raise RuntimeError(f"{scenario_3_cve_id} has no saved NVD record.")

    try:
        cvss = float(scenario_3_record["cvss_score"])
        epss = float(scenario_3_record["epss_score"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("Scenario 3 has incomplete saved threat intelligence.") from exc

    scenario_3_is_kev = str(scenario_3_record.get("kev", "")).casefold() == "true"

    if not (6.0 <= cvss < 7.0 and epss >= 0.10 and scenario_3_is_kev):
        raise RuntimeError(
            "Scenario 3 CVE no longer satisfies CVSS 6.x, EPSS >= 0.10 and KEV requirements."
        )

    ground_truth.append(
        {
            "scenario_id": "S3",
            "scenario_name": "Medium CVSS, high EPSS and KEV",
            "asset_id": s3.asset_id,
            "cve_id": "CVE-2026-42897",
            "expected_tier": "High priority",
            "expected_action": "Prioritise despite medium CVSS",
            "notes": (
                f"CVSS {cvss}; EPSS {epss:.5f}; confirmed KEV; "
                "critical on-premises Exchange Server 2019."
            ),
        }
    )

    # Scenario 4: unpatchable legacy PLC, segmented Purdue zone.
    s4 = select_asset(
        assets,
        "legacy Siemens S7-1200 PLC",
        lambda a: (
            a.vendor == "Siemens"
            and a.product == "SIMATIC S7"
            and a.product_version == "S7-1200"
            and a.asset_class == "OT"
        ),
    )
    s4 = update_asset(
        assets,
        s4.asset_id,
        {
            "firmware_version": "V4.4.0",
            "patching_feasible": False,
            "maintenance_window": "annual_shutdown",
            "internet_exposed": False,
            "reachable_from_corporate_it": False,
            "remote_access_enabled": False,
            "criticality_score": 1.0,
            "criticality_level": 5,
            "exposure_score": 0.20,
            "purdue_level": 1,
            "zone": "Purdue Level 1 - Segmented Cell/Area",
        },
    )
    ground_truth.append(
        {
            "scenario_id": "S4",
            "scenario_name": "Unpatchable legacy PLC",
            "asset_id": s4.asset_id,
            "cve_id": "CVE-2022-38465",
            "expected_tier": "Mitigate",
            "expected_action": "Mitigate with compensating controls; do not patch now",
            "notes": "S7-1200 firmware V4.4.0; vulnerable firmware threshold is below V4.5.0.",
        }
    )

    # Scenario 5: HMI reachable from corporate IT with vendor remote access.
    s5 = select_asset(
        assets,
        "Siemens WinCC HMI",
        lambda a: (
            a.vendor == "Siemens"
            and a.product == "SIMATIC WinCC"
            and a.product_version == "7.5"
            and a.asset_class == "OT"
        ),
    )
    s5 = update_asset(
        assets,
        s5.asset_id,
        {
            "reachable_from_corporate_it": True,
            "remote_access_enabled": True,
            "internet_exposed": False,
            "criticality_score": 0.90,
            "criticality_level": 5,
            "exposure_score": 0.85,
        },
    )
    ground_truth.append(
        {
            "scenario_id": "S5",
            "scenario_name": "Corporate-reachable HMI with vendor access",
            "asset_id": s5.asset_id,
            "cve_id": "CVE-2026-59241",
            "expected_tier": "P1/P2",
            "expected_action": "Elevate due to corporate reachability and vendor remote access",
            "notes": "Vulnerable WinCC 7.5 HMI.",
        }
    )

    # Scenario 6: network-exploitable vulnerability on a safety system.
    s6 = select_asset(
        assets,
        "Honeywell Safety Manager",
        lambda a: (
            a.vendor == "Honeywell" and a.product == "Safety Manager" and a.asset_class == "OT"
        ),
    )
    s6 = update_asset(
        assets,
        s6.asset_id,
        {
            "firmware_version": "R152.2",
            "safety_critical": True,
            "reachable_from_corporate_it": True,
            "remote_access_enabled": True,
            "internet_exposed": False,
            "criticality_score": 1.0,
            "criticality_level": 5,
            "exposure_score": 0.80,
            "patching_feasible": False,
            "maintenance_window": "planned_outage",
        },
    )
    ground_truth.append(
        {
            "scenario_id": "S6",
            "scenario_name": "Network-exploitable safety-system vulnerability",
            "asset_id": s6.asset_id,
            "cve_id": "CVE-2022-30315",
            "expected_tier": "At least P2",
            "expected_action": "Escalate with safety caution",
            "notes": (
                "Critical Safety Manager vulnerability via unauthenticated Safety Builder protocol."
            ),
        }
    )

    # Scenario 7: one CVE affects at least 100 assets.
    cve_7_count = sum(1 for row in existing_rows if row["cve_id"] == SCENARIO_7_CVE)
    if cve_7_count < 100:
        raise RuntimeError(
            f"Scenario 7 failed: {SCENARIO_7_CVE} affects only {cve_7_count} assets."
        )

    ground_truth.append(
        {
            "scenario_id": "S7",
            "scenario_name": "Single CVE affecting 100+ assets",
            "asset_id": "ALL",
            "cve_id": SCENARIO_7_CVE,
            "expected_tier": "Aggregate priority",
            "expected_action": "Prioritise one coordinated remediation campaign",
            "notes": (
                f"This CVE affects {cve_7_count} assets; one action yields broad risk reduction."
            ),
        }
    )

    # Scenario 8: deliberately missing criticality and exposure information.
    selected_asset_ids = {
        s1.asset_id,
        s2.asset_id,
        s3.asset_id,
        s4.asset_id,
        s5.asset_id,
        s6.asset_id,
    }

    rows_by_asset = {}
    for row in existing_rows:
        rows_by_asset.setdefault(row["asset_id"], []).append(row)

    s8 = select_asset(
        assets,
        "asset with an existing finding and missing metadata",
        lambda a: (
            a.asset_id in rows_by_asset
            and a.asset_id not in selected_asset_ids
            and a.asset_class == "IT"
        ),
    )
    s8 = update_asset(
        assets,
        s8.asset_id,
        {
            "criticality_score": None,
            "criticality_level": None,
            "exposure_score": None,
        },
    )
    s8_cve = sorted(row["cve_id"] for row in rows_by_asset[s8.asset_id])[0]

    ground_truth.append(
        {
            "scenario_id": "S8",
            "scenario_name": "Missing criticality and exposure",
            "asset_id": s8.asset_id,
            "cve_id": s8_cve,
            "expected_tier": "Defaults applied and flagged",
            "expected_action": "Apply documented defaults and flag missing data",
            "notes": (
                "criticality_score, criticality_level and exposure_score are intentionally null."
            ),
        }
    )

    # Rebuild the curated findings after planting scenario asset conditions.
    curated = build_findings(assets, MAPPING_PATH)

    findings_by_key = {(row["asset_id"], row["cve_id"]): row for row in existing_rows}

    for finding in curated:
        row = finding.model_dump(mode="json")
        key = (row["asset_id"], row["cve_id"])
        findings_by_key.setdefault(key, row)

    # Materialise every planted scenario pair explicitly.
    # Existing pairs are preserved; missing curated pairs are added once.
    scenario_pair_specs = [
        ("S1", s1, "CVE-2023-20198"),
        ("S2", s2, selected_2["cve_id"]),
        ("S3", s3, "CVE-2026-42897"),
        ("S4", s4, "CVE-2022-38465"),
        ("S5", s5, "CVE-2026-59241"),
        ("S6", s6, "CVE-2022-30315"),
        ("S8", s8, s8_cve),
    ]

    for scenario_id, asset, cve_id in scenario_pair_specs:
        key = (asset.asset_id, cve_id)

        if key not in findings_by_key:
            findings_by_key[key] = {
                "finding_id": (f"SCENARIO-{scenario_id}-{asset.asset_id}-{cve_id}"),
                "asset_id": asset.asset_id,
                "cve_id": cve_id,
                "patching_feasible": asset.patching_feasible,
            }

    # Ensure each planted case has an actual asset-CVE finding.
    required_pairs = {
        (s1.asset_id, "CVE-2023-20198"),
        (s3.asset_id, "CVE-2026-42897"),
        (s4.asset_id, "CVE-2022-38465"),
        (s5.asset_id, "CVE-2026-59241"),
        (s6.asset_id, "CVE-2022-30315"),
    }
    missing = required_pairs - set(findings_by_key)
    if missing:
        raise RuntimeError(f"Scenario findings missing from output: {sorted(missing)}")

    # Keep patchability consistent for every finding on each modified asset.
    current_assets = {asset.asset_id: asset for asset in assets}
    final_findings = []
    for key in sorted(findings_by_key):
        row = dict(findings_by_key[key])
        asset = current_assets.get(row["asset_id"])
        if asset is not None:
            row["patching_feasible"] = asset.patching_feasible

            if not row.get("detection_source"):
                row["detection_source"] = (
                    "passive OT monitoring" if asset.asset_class == "OT" else "scanner"
                )

        if not row.get("first_seen"):
            digest = sha256(f"{row['asset_id']}|{row['cve_id']}".encode("utf-8")).digest()
            from datetime import date, timedelta

            row["first_seen"] = (
                date(2024, 1, 1) + timedelta(days=int.from_bytes(digest[:4], "big") % 900)
            ).isoformat()

        if not row.get("status"):
            row["status"] = "open"

        final_findings.append(row)

    if len(final_findings) < 20_000:
        raise RuntimeError("Final findings count fell below 20,000.")

    if len({(row["asset_id"], row["cve_id"]) for row in final_findings}) != len(final_findings):
        raise RuntimeError("Duplicate asset-CVE pairs detected.")

    # Persist the modified asset inventory.
    asset_rows = [asset.model_dump(mode="json") for asset in assets]
    write_csv(ASSET_PATH, asset_rows)
    write_csv(FINDING_PATH, final_findings)
    write_csv(GROUND_TRUTH_PATH, ground_truth)

    print("\n=== WEEK 3 SCENARIO OUTPUT ===")
    print("Assets:", len(assets))
    print("Findings:", len(final_findings))
    print("Unique CVEs:", len({row["cve_id"] for row in final_findings}))
    print("Ground-truth cases:", len(ground_truth))
    print("Scenario 7 affected assets:", cve_7_count)
    print("Duplicate pairs: 0")
    print("Assets written:", ASSET_PATH)
    print("Findings written:", FINDING_PATH)
    print("Ground truth written:", GROUND_TRUTH_PATH)


if __name__ == "__main__":
    main()
