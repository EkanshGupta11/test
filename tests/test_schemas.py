import pytest
from pydantic import ValidationError

from vpe.ingest.schemas import Asset, EnrichedFinding, Finding, Vulnerability


def test_valid_asset():
    asset = Asset(
        asset_id="ASSET001",
        asset_name="Web Server",
        asset_type="IT",
        criticality_score=0.8,
        exposure_score=1.0,
        vendor="Example Vendor",
        product="Web Server",
        product_version="2.4",
        zone="internet_edge",
    )

    assert asset.asset_class == "IT"
    assert asset.asset_type == "Server"
    assert asset.product_version == "2.4"


def test_asset_allows_unknown_inventory_values():
    asset = Asset(
        asset_id="ASSET002",
        asset_name="Legacy PLC",
        asset_type="OT",
    )

    assert asset.criticality_score is None
    assert asset.exposure_score is None
    assert asset.patching_feasible is None


def test_asset_rejects_out_of_range_criticality():
    with pytest.raises(ValidationError):
        Asset(
            asset_id="ASSET001",
            asset_name="Web Server",
            asset_type="IT",
            criticality_score=1.1,
        )


def test_asset_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        Asset(
            asset_id="ASSET001",
            asset_name="Web Server",
            asset_type="IT",
            criticality_score=0.8,
            unexpected_field="value",
        )


def test_vulnerability_keeps_missing_feed_values_unknown():
    vulnerability = Vulnerability(cve_id="CVE-2026-1234")

    assert vulnerability.cvss_score is None
    assert vulnerability.epss_score is None
    assert vulnerability.is_kev is None


def test_vulnerability_rejects_invalid_cvss_score():
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-1234",
            cvss_score=11,
        )


def test_vulnerability_rejects_invalid_epss_score():
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-1234",
            epss_score=1.5,
        )


def test_vulnerability_rejects_invalid_cve_id():
    with pytest.raises(ValidationError):
        Vulnerability(cve_id="not-a-cve")


def test_valid_finding():
    finding = Finding(
        finding_id="F001",
        asset_id="ASSET001",
        cve_id="CVE-2026-1234",
        patching_feasible=False,
    )

    assert finding.patching_feasible is False


def test_enriched_finding_keeps_missing_data_explicit():
    finding = EnrichedFinding(
        finding_id="F001",
        asset_id="ASSET001",
        cve_id="CVE-2026-1234",
        vulnerability=Vulnerability(cve_id="CVE-2026-1234"),
        data_flags=["missing_cvss", "missing_epss"],
    )

    assert finding.vulnerability.cvss_score is None
    assert finding.vulnerability.epss_score is None
    assert finding.vulnerability.is_kev is None
    assert finding.data_flags == ["missing_cvss", "missing_epss"]


def test_enriched_finding_rejects_mismatched_cve():
    with pytest.raises(ValidationError):
        EnrichedFinding(
            finding_id="F001",
            asset_id="ASSET001",
            cve_id="CVE-2026-1234",
            vulnerability=Vulnerability(cve_id="CVE-2026-5678"),
        )


def test_asset_supports_sector_and_site_metadata():
    asset = Asset(
        asset_id="ASSET001",
        asset_name="Legacy PLC",
        asset_type="OT",
        sector="power_utility",
        site_id="PU-001",
        site_name="North Generation Station",
        purdue_level=0,
    )

    assert asset.sector == "power_utility"
    assert asset.site_id == "PU-001"
    assert asset.purdue_level == 0


def test_asset_allows_missing_site_metadata():
    asset = Asset(
        asset_id="ASSET002",
        asset_name="Bank Server",
        asset_type="IT",
    )

    assert asset.sector is None
    assert asset.site_id is None
    assert asset.purdue_level is None


def test_asset_rejects_invalid_purdue_level():
    with pytest.raises(ValidationError):
        Asset(
            asset_id="ASSET003",
            asset_name="PLC",
            asset_type="OT",
            purdue_level=6,
        )


def test_legacy_asset_type_input_remains_compatible():
    asset = Asset(
        asset_id="LEGACY001",
        asset_name="Legacy PLC",
        asset_type="OT",
    )

    assert asset.asset_class == "OT"
    assert asset.asset_type == "PLC"


def test_canonical_asset_inventory_fields():
    asset = Asset(
        asset_id="CANON001",
        asset_name="Control HMI",
        asset_class="OT",
        asset_type="HMI",
        criticality=4,
        safety_impact=True,
        network_zone="Control/Supervisory (Level 2-3)",
        patchable="Only at planned outage",
        next_maintenance_window="2027-06-15",
        owner="Power Operations",
        existing_controls=["Network segmentation firewall"],
    )

    assert asset.asset_class == "OT"
    assert asset.asset_type == "HMI"
    assert asset.criticality == 4
    assert asset.safety_impact is True
    assert asset.patchable == "Only at planned outage"
    assert str(asset.next_maintenance_window) == "2027-06-15"
    assert asset.owner == "Power Operations"
    assert asset.existing_controls == ["Network segmentation firewall"]


def test_asset_rejects_invalid_patchability_enum():
    with pytest.raises(ValidationError):
        Asset(
            asset_id="BADPATCH001",
            asset_name="PLC",
            asset_class="OT",
            asset_type="PLC",
            patchable="Sometimes",
        )


def test_finding_supports_section_73_metadata():
    finding = Finding(
        finding_id="F002",
        asset_id="ASSET001",
        cve_id="CVE-2026-1234",
        detection_source="passive OT monitoring",
        first_seen="2026-12-01",
        status="open",
        proof="Observed vulnerable service banner",
        port=102,
        service="s7comm",
    )

    assert finding.detection_source == "passive OT monitoring"
    assert str(finding.first_seen) == "2026-12-01"
    assert finding.status == "open"
    assert finding.port == 102


def test_finding_rejects_invalid_status():
    with pytest.raises(ValidationError):
        Finding(
            finding_id="F003",
            asset_id="ASSET001",
            cve_id="CVE-2026-1234",
            status="unknown",
        )
