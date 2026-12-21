import csv
import re
from collections import Counter
from pathlib import Path

import yaml

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        raise FileNotFoundError(f"Required Week 3 file missing: {path}")
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def _bool(row: dict[str, str], field: str) -> bool | None:
    value = row.get(field)
    if value is None or value == "":
        return None
    if value.casefold() == "true":
        return True
    if value.casefold() == "false":
        return False
    return None


def _number(row: dict[str, str], field: str) -> float | None:
    value = row.get(field)
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def validate_week3_outputs(
    base_dir: Path = Path("data/synthetic"),
) -> None:
    """Validate Week 3 dataset structure and all eight planted scenarios."""
    asset_rows = _read_csv(base_dir / "assets.csv")
    finding_rows = _read_csv(base_dir / "findings.csv")
    ground_truth_rows = _read_csv(base_dir / "ground_truth.csv")
    enrichment_rows = _read_csv(base_dir / "cve_enrichment.csv")

    assets = {row["asset_id"]: row for row in asset_rows}
    enrichment = {row["cve_id"]: row for row in enrichment_rows}
    truth = {row["scenario_id"]: row for row in ground_truth_rows}
    pairs = {(row["asset_id"], row["cve_id"]) for row in finding_rows}

    assets_by_cve: dict[str, set[str]] = {}
    for row in finding_rows:
        assets_by_cve.setdefault(row["cve_id"], set()).add(row["asset_id"])

    errors: list[str] = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            errors.append(message)

    def require_pair(scenario_id: str, asset_id: str, cve_id: str) -> None:
        require(
            (asset_id, cve_id) in pairs,
            f"{scenario_id}: missing finding for {asset_id} / {cve_id}.",
        )

    def get_scenario_asset(scenario_id: str) -> dict[str, str]:
        case = truth.get(scenario_id)
        if case is None:
            errors.append(f"{scenario_id}: ground-truth row missing.")
            return {}

        asset_id = case.get("asset_id", "")
        asset = assets.get(asset_id)
        if asset is None:
            errors.append(f"{scenario_id}: asset {asset_id} missing.")
            return {}

        require_pair(scenario_id, asset_id, case.get("cve_id", ""))
        return asset

    def check_intel(
        scenario_id: str,
        cve_id: str,
        *,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
        epss_min: float | None = None,
        epss_max: float | None = None,
        kev: bool | None = None,
    ) -> None:
        record = enrichment.get(cve_id)
        require(record is not None, f"{scenario_id}: {cve_id} missing from enrichment.")
        if record is None:
            return

        require(
            _bool(record, "nvd_available") is True,
            f"{scenario_id}: {cve_id} has no NVD record.",
        )
        cvss = _number(record, "cvss_score")
        epss = _number(record, "epss_score")

        if cvss_min is not None:
            require(
                cvss is not None and cvss >= cvss_min,
                f"{scenario_id}: CVSS for {cve_id} must be >= {cvss_min}.",
            )
        if cvss_max is not None:
            require(
                cvss is not None and cvss < cvss_max,
                f"{scenario_id}: CVSS for {cve_id} must be < {cvss_max}.",
            )
        if epss_min is not None:
            require(
                epss is not None and epss >= epss_min,
                f"{scenario_id}: EPSS for {cve_id} must be >= {epss_min}.",
            )
        if epss_max is not None:
            require(
                epss is not None and epss <= epss_max,
                f"{scenario_id}: EPSS for {cve_id} must be <= {epss_max}.",
            )
        if kev is not None:
            require(
                _bool(record, "kev") is kev,
                f"{scenario_id}: KEV status for {cve_id} must be {kev}.",
            )

    # Dataset-wide invariants.
    require(len(asset_rows) >= 1000, "At least 1,000 assets are required.")
    require(len(finding_rows) >= 20_000, "At least 20,000 findings are required.")
    require(len(assets) == len(asset_rows), "Duplicate asset IDs detected.")
    require(
        len(pairs) == len(finding_rows),
        "Duplicate asset-CVE pairs detected.",
    )

    type_counts = Counter(row.get("asset_class") for row in asset_rows)
    require(
        type_counts.get("IT", 0) == 600 and type_counts.get("OT", 0) == 400,
        "Asset split must be exactly 600 IT / 400 OT.",
    )
    allowed_asset_types = {
        "Server",
        "Workstation",
        "Network device",
        "Database",
        "Web app",
        "PLC",
        "RTU",
        "HMI",
        "SCADA server",
        "Historian",
        "Engineering workstation",
        "Safety system",
        "Industrial switch",
        "Gateway",
        "other",
    }
    allowed_patchability = {
        "Yes",
        "Needs vendor approval",
        "Only at planned outage",
        "No (end-of-life)",
    }
    require(
        all(row.get("asset_class") in {"IT", "OT"} for row in asset_rows),
        "Every asset must have an IT/OT asset_class.",
    )
    require(
        all(row.get("asset_type") in allowed_asset_types for row in asset_rows),
        "Every asset must have a valid granular asset_type.",
    )
    require(
        all(row.get("patchable") in allowed_patchability for row in asset_rows),
        "Every asset must have a valid patchability enum.",
    )
    require(
        all(
            bool(row.get("next_maintenance_window"))
            for row in asset_rows
            if row.get("asset_class") == "OT"
        ),
        "Every OT asset must have a next maintenance-window date.",
    )
    require(
        all(
            row.get("detection_source") in {"scanner", "passive OT monitoring", "manual"}
            and bool(row.get("first_seen"))
            and row.get("status") in {"open", "mitigated", "accepted", "patched"}
            for row in finding_rows
        ),
        "Every finding must have valid detection_source, first_seen and status.",
    )
    require(
        len({row.get("sector") for row in asset_rows}) >= 2,
        "At least two sectors are required.",
    )
    require(
        len({row.get("site_id") for row in asset_rows}) >= 2,
        "Multiple sites are required.",
    )
    require(
        all(row.get("asset_id") in assets for row in finding_rows),
        "A finding references an unknown asset.",
    )
    require(
        all(CVE_PATTERN.fullmatch(row.get("cve_id", "")) for row in finding_rows),
        "Malformed CVE ID detected.",
    )

    expected_ids = {f"S{i}" for i in range(1, 9)}
    require(
        set(truth) == expected_ids and len(ground_truth_rows) == 8,
        "Ground truth must contain exactly S1 through S8.",
    )

    # S1: exposed Cisco IOS XE gateway with vulnerable Web UI state.
    s1 = get_scenario_asset("S1")
    if s1:
        require(
            s1.get("vendor") == "Cisco"
            and s1.get("product") == "IOS XE"
            and s1.get("product_version") == "17.6.5"
            and s1.get("asset_class") == "IT"
            and s1.get("asset_type") == "Gateway",
            "S1: expected Cisco IOS XE 17.6.5 IT gateway.",
        )
        for field in ("internet_exposed", "remote_access_enabled", "web_ui_enabled"):
            require(_bool(s1, field) is True, f"S1: {field} must be true.")
        require(
            _bool(s1, "web_ui_security_smu_installed") is False,
            "S1: Cisco Web UI security SMU must be explicitly absent.",
        )
    check_intel("S1", "CVE-2023-20198", kev=True)

    # S2: CVSS 9.8, EPSS <= 0.01, not KEV, isolated low-criticality server.
    s2 = get_scenario_asset("S2")
    if s2:
        require(
            s2.get("asset_class") == "IT"
            and s2.get("asset_type") == "Web app"
            and s2.get("vendor") == "Apache"
            and s2.get("product") == "HTTP Server"
            and s2.get("product_version") in {"2.4.55", "2.4.58"},
            "S2: expected an IT server.",
        )
        for field in (
            "internet_exposed",
            "reachable_from_corporate_it",
            "remote_access_enabled",
        ):
            require(_bool(s2, field) is False, f"S2: {field} must be false.")

        require(
            s2.get("network_zone") == "air_gapped" and s2.get("zone") == "air_gapped",
            "S2: network zone must be air-gapped.",
        )

        require(
            _number(s2, "criticality_score") is not None
            and _number(s2, "criticality_score") <= 0.10,
            "S2: criticality score must be <= 0.10.",
        )
        require(
            _number(s2, "exposure_score") is not None and _number(s2, "exposure_score") <= 0.05,
            "S2: exposure score must be <= 0.05.",
        )
        check_intel(
            "S2",
            truth.get("S2", {}).get("cve_id", ""),
            cvss_min=9.8,
            cvss_max=9.9,
            epss_max=0.01,
            kev=False,
        )

    # S3: Exchange Server, CVSS 6.x, high EPSS and KEV.
    s3 = get_scenario_asset("S3")
    if s3:
        require(
            s3.get("vendor") == "Microsoft"
            and s3.get("product") == "Exchange Server"
            and s3.get("product_version") == "2019"
            and s3.get("asset_class") == "IT"
            and s3.get("asset_type") == "Server",
            "S3: expected Microsoft Exchange Server 2019.",
        )
        for field in (
            "internet_exposed",
            "reachable_from_corporate_it",
            "remote_access_enabled",
        ):
            require(_bool(s3, field) is True, f"S3: {field} must be true.")
        require(
            _number(s3, "criticality_score") == 1.0,
            "S3: criticality score must be 1.0.",
        )
    check_intel(
        "S3",
        "CVE-2026-42897",
        cvss_min=6.0,
        cvss_max=7.0,
        epss_min=0.10,
        kev=True,
    )

    # S4: segmented, unpatchable Siemens S7-1200 PLC.
    s4 = get_scenario_asset("S4")
    if s4:
        require(
            s4.get("vendor") == "Siemens"
            and s4.get("product") == "SIMATIC S7"
            and s4.get("product_version") == "S7-1200"
            and s4.get("firmware_version") == "V4.4.0"
            and s4.get("asset_class") == "OT"
            and s4.get("asset_type") == "PLC",
            "S4: expected Siemens S7-1200 firmware V4.4.0 OT PLC.",
        )
        require(
            _bool(s4, "patching_feasible") is False
            and s4.get("patchable") == "Only at planned outage",
            "S4: PLC must be unpatchable except at a planned outage.",
        )
        require(
            any(
                marker in s4.get("maintenance_window", "").casefold()
                for marker in ("annual", "shutdown", "planned_outage")
            ),
            "S4: expected annual shutdown or planned outage.",
        )
        require(
            _bool(s4, "internet_exposed") is False
            and _bool(s4, "reachable_from_corporate_it") is False
            and _bool(s4, "remote_access_enabled") is False,
            "S4: PLC must be isolated.",
        )
        require(
            s4.get("purdue_level") == "1" and "segmented" in s4.get("zone", "").casefold(),
            "S4: expected segmented Purdue Level 1 zone.",
        )

    # S5: corporate-reachable WinCC HMI with vendor access.
    s5 = get_scenario_asset("S5")
    if s5:
        require(
            s5.get("vendor") == "Siemens"
            and s5.get("product") == "SIMATIC WinCC"
            and s5.get("product_version") == "7.5"
            and s5.get("asset_class") == "OT"
            and s5.get("asset_type") == "HMI",
            "S5: expected Siemens WinCC 7.5 OT HMI.",
        )
        require(
            _bool(s5, "reachable_from_corporate_it") is True
            and _bool(s5, "remote_access_enabled") is True
            and _bool(s5, "internet_exposed") is False,
            "S5: incorrect HMI reachability or remote-access conditions.",
        )

    # S6: network-reachable, unpatchable Honeywell safety system.
    s6 = get_scenario_asset("S6")
    if s6:
        require(
            s6.get("vendor") == "Honeywell"
            and s6.get("product") == "Safety Manager"
            and s6.get("firmware_version") == "R152.2"
            and s6.get("asset_class") == "OT"
            and s6.get("asset_type") == "Safety system",
            "S6: expected Honeywell Safety Manager R152.2 OT asset.",
        )
        require(
            _bool(s6, "safety_impact") is True
            and _bool(s6, "patching_feasible") is False
            and s6.get("patchable") == "Only at planned outage"
            and _bool(s6, "reachable_from_corporate_it") is True
            and _bool(s6, "remote_access_enabled") is True,
            "S6: incorrect safety, patchability or reachability conditions.",
        )
        require(
            "planned" in s6.get("maintenance_window", "").casefold(),
            "S6: planned outage must be specified.",
        )

    # S7: one CVE affecting at least 100 distinct assets.
    s7 = truth.get("S7", {})
    s7_cve = s7.get("cve_id", "")
    s7_assets = assets_by_cve.get(s7_cve, set())
    require(
        s7.get("asset_id") == "ALL" and len(s7_assets) >= 100,
        f"S7: expected one CVE affecting >=100 assets; got {len(s7_assets)}.",
    )

    # S8: finding-bearing Oracle IT asset with intentionally missing metadata.
    s8 = get_scenario_asset("S8")
    if s8:
        require(
            s8.get("vendor") == "Oracle"
            and s8.get("product") == "Oracle Database"
            and s8.get("asset_class") == "IT"
            and s8.get("asset_type") == "Database",
            "S8: expected an Oracle Database IT asset.",
        )
        for field in ("criticality_score", "criticality_level", "exposure_score"):
            require(
                s8.get(field) in (None, ""),
                f"S8: {field} must intentionally be missing.",
            )

    # Ensure Scenario 1 mapping carries the same applicability condition.
    mapping = yaml.safe_load(Path("config/product_cve_map.yaml").read_text(encoding="utf-8-sig"))
    s1_mapping = next(
        (
            item
            for item in mapping.get("scenario_cves", [])
            if item.get("cve_id") == "CVE-2023-20198"
        ),
        None,
    )
    require(
        s1_mapping is not None
        and s1_mapping.get("required_conditions", {}).get("web_ui_security_smu_installed") is False,
        "S1: product mapping must require security SMU not installed.",
    )

    if errors:
        raise RuntimeError("Week 3 validation failed:\n- " + "\n- ".join(errors))

    print("PASS: at least 1,000 assets; exact 600 IT / 400 OT split.")
    print(f"PASS: {len(finding_rows):,} unique asset-CVE pairs.")
    print(f"PASS: {len({row['cve_id'] for row in finding_rows})} unique CVEs.")
    print("PASS: all eight planted scenarios satisfy their contracts.")
    print("PASS: Cisco security-SMU applicability is explicitly represented.")
