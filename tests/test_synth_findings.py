from pathlib import Path

from vpe.ingest.schemas import Asset
from vpe.synth.assets import generate_assets
from vpe.synth.findings import (
    _firmware_is_before,
    _matches_condition,
    _matches_scenario,
    build_findings,
)

CONFIG = Path("config/synthetic.yaml")


def get_modicon_asset(model: str, firmware: str):
    assets = generate_assets(CONFIG)
    asset = next(
        item
        for item in assets
        if item.vendor == "Schneider Electric"
        and item.product == "Modicon"
        and item.product_version == model
    )
    return asset.model_copy(update={"firmware_version": firmware})


def test_firmware_numeric_comparison():
    assert _firmware_is_before("SV3.49", "SV3.50")
    assert not _firmware_is_before("SV3.50", "SV3.50")
    assert not _firmware_is_before("SV3.60", "SV3.50")


def test_m340_firmware_cutoff():
    mapping = {"affected_firmware_by_model": {"M340": "SV3.50"}}

    assert _matches_condition(
        get_modicon_asset("M340", "SV3.49"),
        mapping,
    )
    assert not _matches_condition(
        get_modicon_asset("M340", "SV3.50"),
        mapping,
    )


def test_m580_firmware_cutoff():
    mapping = {"affected_firmware_by_model": {"M580": "SV4.10"}}

    assert _matches_condition(
        get_modicon_asset("M580", "SV4.09"),
        mapping,
    )
    assert not _matches_condition(
        get_modicon_asset("M580", "SV4.21"),
        mapping,
    )


def test_firmware_mapping_does_not_cross_product_models():
    mapping = {"affected_firmware_by_model": {"M340": "SV3.50"}}

    assert not _matches_condition(
        get_modicon_asset("M580", "SV4.09"),
        mapping,
    )


def test_missing_firmware_fails_closed():
    mapping = {"affected_firmware_by_model": {"M340": "SV3.50"}}

    assert not _matches_condition(
        get_modicon_asset("M340", ""),
        mapping,
    )


def test_scenario_string_conditions_use_value_equality():
    asset = get_modicon_asset("M340", "SV3.49")

    assert _matches_scenario(
        asset,
        {
            "vendor": "Schneider Electric",
            "product": "Modicon",
            "required_conditions": {
                "product_version": "M340",
                "firmware_version": "SV3.49",
            },
        },
    )


def test_curated_modicon_mappings_generate_findings():
    assets = generate_assets(CONFIG)
    findings = __import__(
        "vpe.synth.findings",
        fromlist=["build_findings"],
    ).build_findings(
        assets,
        Path("config/product_cve_map.yaml"),
    )

    modicon_cves = {
        "CVE-2019-6841",
        "CVE-2019-6842",
        "CVE-2019-6843",
        "CVE-2019-6844",
        "CVE-2019-6846",
        "CVE-2019-6847",
    }

    modicon_assets = {
        asset.asset_id: asset
        for asset in assets
        if asset.vendor == "Schneider Electric" and asset.product == "Modicon"
    }

    matches = [
        finding
        for finding in findings
        if finding.cve_id in modicon_cves and finding.asset_id in modicon_assets
    ]

    assert matches

    for finding in matches:
        asset = modicon_assets[finding.asset_id]
        cutoff = {
            "M340": "SV3.50",
            "M580": "SV4.10",
        }[asset.product_version]

        assert _firmware_is_before(
            asset.firmware_version,
            cutoff,
        )


def test_apache_manual_mapping_version_range():
    asset = Asset(
        asset_id="APACHE001",
        asset_name="Apache Web Application",
        asset_class="IT",
        asset_type="Web app",
        vendor="Apache",
        product="HTTP Server",
        product_version="2.4.58",
    )

    assert _matches_condition(
        asset,
        {"affected_versions": ["2.4 before 2.4.60"]},
    )
    assert _matches_condition(
        asset,
        {"affected_versions": ["2.4 before 2.4.68"]},
    )


def test_apache_manual_mapping_excludes_fixed_version():
    asset = Asset(
        asset_id="APACHE002",
        asset_name="Apache Web Application",
        asset_class="IT",
        asset_type="Web app",
        vendor="Apache",
        product="HTTP Server",
        product_version="2.4.60",
    )

    assert not _matches_condition(
        asset,
        {"affected_versions": ["2.4 before 2.4.60"]},
    )


def test_cisco_manual_mapping_requires_web_ui_conditions():
    asset = Asset(
        asset_id="CISCO001",
        asset_name="Cisco Gateway",
        asset_class="IT",
        asset_type="Gateway",
        vendor="Cisco",
        product="IOS XE",
        product_version="17.6.5",
        web_ui_enabled=True,
        web_ui_security_smu_installed=False,
    )

    mapping = {
        "affected_models": ["17.6.5"],
        "required_conditions": {
            "web_ui_enabled": True,
            "web_ui_security_smu_installed": False,
        },
    }

    assert _matches_condition(asset, mapping)

    protected_asset = asset.model_copy(update={"web_ui_security_smu_installed": True})
    assert not _matches_condition(protected_asset, mapping)


def test_manual_product_map_is_loaded_by_finding_generator():
    asset = Asset(
        asset_id="MANUAL-CISCO-001",
        asset_name="Cisco IOS XE Gateway",
        asset_class="IT",
        asset_type="Gateway",
        vendor="Cisco",
        product="IOS XE",
        product_version="17.6.5",
        web_ui_enabled=True,
        web_ui_security_smu_installed=False,
    )

    findings = build_findings(
        [asset],
        Path("config/product_cve_map.yaml"),
        include_manual=True,
    )

    assert any(
        finding.cve_id == "CVE-2023-20198" and finding.asset_id == asset.asset_id
        for finding in findings
    )


def test_manual_mapping_entries_have_sources_and_review_status():
    import yaml

    data = yaml.safe_load(
        Path("config/manual_product_cve_map.yaml").read_text(encoding="utf-8-sig")
    )

    mappings = [mapping for family in data["product_families"] for mapping in family["mappings"]]

    assert mappings
    assert all(
        mapping.get("review_status") == "manually_verified" and mapping.get("source_urls")
        for mapping in mappings
    )


def test_apache_38474_requires_vulnerable_rewrite_configuration():
    base = {
        "affected_versions": ["2.4 before 2.4.60"],
        "required_conditions": {
            "mod_rewrite_enabled": True,
            "unsafe_rewrite_rules_present": True,
        },
    }

    asset = Asset(
        asset_id="APACHE-REWRITE-001",
        asset_name="Apache HTTP Server",
        asset_class="IT",
        asset_type="Web app",
        vendor="Apache",
        product="HTTP Server",
        product_version="2.4.58",
        mod_rewrite_enabled=True,
        unsafe_rewrite_rules_present=True,
    )

    assert _matches_condition(asset, base)

    no_module = asset.model_copy(update={"mod_rewrite_enabled": False})
    assert not _matches_condition(no_module, base)

    safe_rules = asset.model_copy(update={"unsafe_rewrite_rules_present": False})
    assert not _matches_condition(safe_rules, base)


def test_s7_2011_firmware_cutoffs():
    cve_20001 = {"affected_firmware_by_model": {"S7-1200": "V2.0.3"}}
    cve_20002 = {"affected_firmware_by_model": {"S7-1200": "V2.0.2"}}

    old = Asset(
        asset_id="S7-OLD",
        asset_name="Legacy S7-1200 PLC",
        asset_class="OT",
        asset_type="PLC",
        vendor="Siemens",
        product="SIMATIC S7",
        product_version="S7-1200",
        firmware_version="V2.0.1",
    )
    fixed_20002 = old.model_copy(update={"firmware_version": "V2.0.2"})
    fixed_20001 = old.model_copy(update={"firmware_version": "V2.0.3"})

    assert _matches_condition(old, cve_20001)
    assert _matches_condition(old, cve_20002)
    assert _matches_condition(fixed_20002, cve_20001)
    assert not _matches_condition(fixed_20002, cve_20002)
    assert not _matches_condition(fixed_20001, cve_20001)


def test_manual_apache_rule_overrides_cpe_candidate():
    base = Asset(
        asset_id="APACHE-MANUAL-001",
        asset_name="Apache HTTP Server",
        asset_class="IT",
        asset_type="Web app",
        vendor="Apache",
        product="HTTP Server",
        product_version="2.4.58",
        mod_rewrite_enabled=True,
        unsafe_rewrite_rules_present=False,
    )

    mapping = Path("config/product_cve_map.yaml")

    without_unsafe_rules = build_findings(
        [base],
        mapping,
        include_manual=True,
    )
    assert not any(item.cve_id == "CVE-2024-38474" for item in without_unsafe_rules)

    vulnerable_configuration = base.model_copy(update={"unsafe_rewrite_rules_present": True})

    with_unsafe_rules = build_findings(
        [vulnerable_configuration],
        mapping,
        include_manual=True,
    )
    assert any(item.cve_id == "CVE-2024-38474" for item in with_unsafe_rules)


def test_manual_mapping_file_has_no_duplicate_base_rules():
    import yaml

    base = yaml.safe_load(Path("config/product_cve_map.yaml").read_text(encoding="utf-8-sig"))
    manual = yaml.safe_load(
        Path("config/manual_product_cve_map.yaml").read_text(encoding="utf-8-sig")
    )

    base_keys = {
        (
            str(family.get("vendor", "")).casefold(),
            str(family.get("product", "")).casefold(),
            mapping.get("cve_id"),
        )
        for family in base.get("product_families", [])
        for mapping in family.get("mappings", [])
    }

    allowed_overrides = {
        ("apache", "http server", "CVE-2024-38474"),
        ("apache", "http server", "CVE-2026-44631"),
    }

    duplicate_keys = {
        (
            str(family.get("vendor", "")).casefold(),
            str(family.get("product", "")).casefold(),
            mapping.get("cve_id"),
        )
        for family in manual.get("product_families", [])
        for mapping in family.get("mappings", [])
    } & base_keys

    assert duplicate_keys <= allowed_overrides
