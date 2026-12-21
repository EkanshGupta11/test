from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

AssetClass = Literal["IT", "OT"]
AssetType = Literal[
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
]
PatchableStatus = Literal[
    "Yes",
    "Needs vendor approval",
    "Only at planned outage",
    "No (end-of-life)",
]
FindingStatus = Literal["open", "mitigated", "accepted", "patched"]
DetectionSource = Literal["scanner", "passive OT monitoring", "manual"]


def _infer_asset_type(data: dict) -> str:
    text = " ".join(
        str(data.get(key) or "") for key in ("asset_name", "vendor", "product", "operating_system")
    ).casefold()

    if "safety" in text:
        return "Safety system"
    if "plc" in text or "simatic s7" in text:
        return "PLC"
    if "rtu" in text or "modicon" in text:
        return "RTU"
    if "hmi" in text or "wincc" in text:
        return "HMI"
    if "scada" in text:
        return "SCADA server"
    if "historian" in text or "pi system" in text:
        return "Historian"
    if "engineering workstation" in text or "tia portal" in text:
        return "Engineering workstation"
    if "industrial switch" in text:
        return "Industrial switch"
    if "gateway" in text or "vpn" in text:
        return "Gateway"
    if "database" in text:
        return "Database"
    if "wordpress" in text or "web application" in text or "apache http" in text:
        return "Web app"
    if "workstation" in text:
        return "Workstation"
    if "network device" in text or "cisco" in text:
        return "Network device"
    if "server" in text:
        return "Server"
    return "other"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Asset(StrictModel):
    asset_id: str = Field(min_length=1)
    asset_name: str = Field(min_length=1)

    # Canonical Section 7.2 fields.
    asset_class: AssetClass | None = None
    asset_type: AssetType = "other"
    criticality: int | None = Field(default=None, ge=1, le=5)
    safety_impact: bool = False
    network_zone: str | None = None
    patchable: PatchableStatus | None = None
    next_maintenance_window: date | None = None
    owner: str | None = None
    existing_controls: list[str] = Field(default_factory=list)

    # Existing project fields retained for compatibility.
    vendor: str | None = None
    product: str | None = None
    product_version: str | None = None
    firmware_version: str | None = None
    operating_system: str | None = None
    zone: str | None = None

    criticality_score: float | None = Field(default=None, ge=0, le=1)
    exposure_score: float | None = Field(default=None, ge=0, le=1)
    criticality_level: int | None = Field(default=None, ge=1, le=5)

    safety_critical: bool = False
    internet_exposed: bool | None = None
    reachable_from_corporate_it: bool | None = None
    remote_access_enabled: bool | None = None
    web_ui_enabled: bool | None = None
    web_ui_security_smu_installed: bool | None = None
    mod_rewrite_enabled: bool | None = None
    unsafe_rewrite_rules_present: bool | None = None

    patching_feasible: bool | None = None
    maintenance_window: str | None = None

    sector: str | None = None
    site_id: str | None = None
    site_name: str | None = None
    purdue_level: int | None = Field(default=None, ge=0, le=5)

    @model_validator(mode="before")
    @classmethod
    def normalize_legacy_asset_fields(cls, value):
        if not isinstance(value, dict):
            return value

        data = dict(value)

        # Week 1/2 compatibility: old asset_type values represented IT/OT.
        old_type = data.get("asset_type")
        if old_type in ("IT", "OT"):
            data.setdefault("asset_class", old_type)
            data["asset_type"] = _infer_asset_type(data)

        # Keep canonical and legacy aliases synchronized on ingestion.
        if "network_zone" not in data and "zone" in data:
            data["network_zone"] = data["zone"]
        if "zone" not in data and "network_zone" in data:
            data["zone"] = data["network_zone"]

        if "safety_impact" not in data and "safety_critical" in data:
            data["safety_impact"] = data["safety_critical"]
        if "safety_critical" not in data and "safety_impact" in data:
            data["safety_critical"] = data["safety_impact"]

        if "criticality" not in data and data.get("criticality_level") is not None:
            data["criticality"] = data["criticality_level"]
        if "criticality_level" not in data and data.get("criticality") is not None:
            data["criticality_level"] = data["criticality"]

        # A legacy boolean does not reveal the reason patching is infeasible.
        # Therefore, only a positive legacy value maps safely to "Yes".
        if "patchable" not in data and data.get("patching_feasible") is True:
            data["patchable"] = "Yes"

        return data


class Vulnerability(StrictModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")

    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_version: Literal["2.0", "3.0", "3.1", "4.0"] | None = None
    cvss_vector: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    description: str | None = None
    published_date: date | None = None

    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)

    is_kev: bool | None = None
    kev_date_added: date | None = None
    kev_due_date: date | None = None
    kev_ransomware_campaign_use: bool | None = None

    nvd_snapshot_date: date | None = None
    epss_snapshot_date: date | None = None
    kev_snapshot_date: date | None = None


class Finding(StrictModel):
    finding_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")

    detection_source: DetectionSource = "scanner"
    first_seen: date | None = None
    status: FindingStatus = "open"
    proof: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    service: str | None = None

    # Retained for compatibility with existing enrichment/scenario code.
    patching_feasible: bool | None = None


class EnrichedFinding(Finding):
    vulnerability: Vulnerability
    data_flags: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_vulnerability_reference(self):
        if self.cve_id != self.vulnerability.cve_id:
            raise ValueError("finding cve_id must match the enriched vulnerability cve_id")
        return self
