import csv
import re
from datetime import date, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any

import yaml

from vpe.ingest.schemas import Asset, Finding


def _normalise(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _version_numbers(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", value))


def _matches_version(
    asset_version: str | None,
    requirement: str,
) -> bool:
    if not asset_version:
        return False

    if " before " in requirement.lower():
        prefix, cutoff = re.split(
            r"\s+before\s+",
            requirement,
            maxsplit=1,
            flags=re.IGNORECASE,
        )
        prefix_numbers = _version_numbers(prefix)
        current_numbers = _version_numbers(asset_version)
        cutoff_numbers = _version_numbers(cutoff)

        return (
            bool(prefix_numbers)
            and current_numbers[: len(prefix_numbers)] == prefix_numbers
            and current_numbers < cutoff_numbers
        )

    return _normalise(asset_version) == _normalise(requirement)


def _firmware_is_before(
    firmware_version: str | None,
    cutoff: str,
) -> bool:
    """Compare numeric firmware components against an exclusive cutoff."""
    if not firmware_version or not cutoff:
        return False

    current = [int(part) for part in re.findall(r"[0-9]+", firmware_version)]
    limit = [int(part) for part in re.findall(r"[0-9]+", cutoff)]

    if not current or not limit:
        return False

    width = max(len(current), len(limit))
    current.extend([0] * (width - len(current)))
    limit.extend([0] * (width - len(limit)))

    return tuple(current) < tuple(limit)


def _matches_condition(
    asset: Asset,
    mapping: dict[str, Any],
) -> bool:
    affected_models = mapping.get("affected_models", [])

    if affected_models and not any(
        _normalise(model)
        in {
            _normalise(asset.product_version),
            _normalise(asset.product),
        }
        for model in affected_models
    ):
        return False

    affected_versions = mapping.get("affected_versions", [])

    if affected_versions and not any(
        _matches_version(asset.product_version, version) for version in affected_versions
    ):
        return False

    # Explicit hand-curated conditions, such as a required Web UI state.
    for field, expected in mapping.get("required_conditions", {}).items():
        if getattr(asset, field, None) != expected:
            return False

    # Match firmware cutoffs separately for each product model.
    firmware_cutoffs = mapping.get("affected_firmware_by_model", {})

    if firmware_cutoffs:
        model = _normalise(asset.product_version or "")
        cutoff = next(
            (
                version
                for affected_model, version in firmware_cutoffs.items()
                if _normalise(affected_model) == model
            ),
            None,
        )

        if cutoff is None or not _firmware_is_before(
            asset.firmware_version,
            cutoff,
        ):
            return False

    # Preserve fail-closed behaviour for legacy firmware conditions
    # that have not yet been migrated to an explicit matching rule.
    if mapping.get("affected_firmware"):
        return False

    return True


def _matches_family(asset: Asset, family: dict[str, Any]) -> bool:
    return _normalise(asset.vendor) == _normalise(family.get("vendor")) and _normalise(
        asset.product
    ) == _normalise(family.get("product"))


def _matches_scenario(asset: Asset, scenario: dict[str, Any]) -> bool:
    if _normalise(asset.vendor) != _normalise(scenario.get("vendor")):
        return False

    if _normalise(asset.product) != _normalise(scenario.get("product")):
        return False

    if scenario.get("asset_profile"):
        if _normalise(asset.asset_name.split()[0]) != _normalise(scenario["asset_profile"]):
            return False

    for field, expected in scenario.get("required_conditions", {}).items():
        if not hasattr(asset, field):
            return False

        if getattr(asset, field) != expected:
            return False

    return True


def build_findings(
    assets: list[Asset],
    mapping_path: Path,
    *,
    include_manual: bool = False,
    include_scenarios: bool = True,
) -> list[Finding]:
    """Build unique asset-CVE pairs from curated, product-specific mappings."""
    config = yaml.safe_load(mapping_path.read_text(encoding="utf-8-sig"))
    product_families = []

    for family in config.get("product_families", []):
        family_status = str(family.get("mapping_review_status", "")).casefold()

        # CPE-derived families remain review candidates, not production mappings.
        if "cpe-derived" in family_status:
            continue

        approved_or_curated = [
            mapping
            for mapping in family.get("mappings", [])
            if str(mapping.get("mapping_review_status", "")).casefold() != "requires_manual_review"
        ]

        if approved_or_curated:
            product_families.append(
                {
                    **family,
                    "mappings": approved_or_curated,
                }
            )

    manual_mapping_path = mapping_path.with_name("manual_product_cve_map.yaml")

    if include_manual and manual_mapping_path.exists():
        manual_config = yaml.safe_load(manual_mapping_path.read_text(encoding="utf-8-sig")) or {}
        manual_families = manual_config.get("product_families", [])

        def mapping_key(family, mapping):
            return (
                _normalise(family.get("vendor")),
                _normalise(family.get("product")),
                str(mapping.get("cve_id", "")).upper(),
            )

        manual_override_keys = {
            mapping_key(family, mapping)
            for family in manual_families
            for mapping in family.get("mappings", [])
        }

        filtered_families = []

        for family in product_families:
            retained = [
                mapping
                for mapping in family.get("mappings", [])
                if mapping_key(family, mapping) not in manual_override_keys
            ]

            if retained:
                filtered_families.append(
                    {
                        **family,
                        "mappings": retained,
                    }
                )

        product_families = filtered_families + manual_families

    findings: list[Finding] = []
    seen_pairs: set[tuple[str, str]] = set()

    def add_finding(asset: Asset, cve_id: str) -> None:
        pair = (asset.asset_id, cve_id)

        if pair in seen_pairs:
            return

        seen_pairs.add(pair)
        digest = sha256(f"{asset.asset_id}|{cve_id}".encode("utf-8")).digest()
        first_seen = date(2024, 1, 1) + timedelta(days=int.from_bytes(digest[:4], "big") % 900)

        findings.append(
            Finding(
                finding_id=f"FND-{len(findings) + 1:07d}",
                asset_id=asset.asset_id,
                cve_id=cve_id,
                detection_source=(
                    "passive OT monitoring" if asset.asset_class == "OT" else "scanner"
                ),
                first_seen=first_seen,
                status="open",
                patching_feasible=asset.patching_feasible,
            )
        )

    for family in product_families:
        for asset in assets:
            if not _matches_family(asset, family):
                continue

            for mapping in family.get("mappings", []):
                if _matches_condition(asset, mapping):
                    add_finding(asset, mapping["cve_id"])

    if include_scenarios:
        for scenario in config.get("scenario_cves", []):
            for asset in assets:
                if _matches_scenario(asset, scenario):
                    add_finding(asset, scenario["cve_id"])

    return findings


def write_findings(
    findings: list[Finding],
    output_path: Path,
    minimum_pairs: int = 20_000,
) -> None:
    if len(findings) < minimum_pairs:
        raise ValueError(
            f"Only {len(findings):,} valid asset-CVE pairs were generated; "
            f"the minimum is {minimum_pairs:,}. "
            "Expand the curated product-to-CVE mappings."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(Finding.model_fields),
        )
        writer.writeheader()

        for finding in findings:
            writer.writerow(finding.model_dump(mode="json"))


def generate_findings(
    assets: list[Asset],
    mapping_path: Path = Path("config/product_cve_map.yaml"),
    output_path: Path = Path("data/synthetic/findings.csv"),
    minimum_pairs: int = 20_000,
) -> list[Finding]:
    findings = build_findings(assets, mapping_path)
    write_findings(findings, output_path, minimum_pairs)
    return findings
