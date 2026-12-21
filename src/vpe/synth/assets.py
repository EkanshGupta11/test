from __future__ import annotations

import csv
import random
from datetime import date, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any

import yaml

from vpe.ingest.schemas import Asset

GRANULAR_TYPES = {
    "Windows Server": "Server",
    "Linux Server": "Server",
    "Database Server": "Database",
    "Network Device": "Network device",
    "Web Application": "Web app",
    "Workstation": "Workstation",
    "WordPress Web Application": "Web app",
    "PLC": "PLC",
    "RTU": "RTU",
    "HMI": "HMI",
    "SCADA Server": "SCADA server",
    "Historian": "Historian",
    "Engineering Workstation": "Engineering workstation",
    "Industrial Switch": "Industrial switch",
    "Safety Controller": "Safety system",
}

IT_CONTROLS = [
    "Endpoint detection and response",
    "Host firewall",
    "Centralized logging",
    "Patch management",
]
OT_CONTROLS = [
    "Network segmentation firewall",
    "Passive OT monitoring",
    "Offline configuration backup",
    "Controlled vendor remote access",
]


def _load_config(config_path: Path) -> dict[str, Any]:
    try:
        with config_path.open("r", encoding="utf-8") as file:
            config = yaml.safe_load(file)
    except OSError as exc:
        raise RuntimeError(f"Could not read synthetic config: {config_path}") from exc

    if not isinstance(config, dict):
        raise ValueError("Synthetic configuration must be a YAML mapping.")

    return config


def _validate_config(config: dict[str, Any]) -> None:
    dataset = config["dataset"]
    sectors = config["sectors"]
    profiles = config["asset_profiles"]

    expected_total = dataset["asset_count"]
    actual_total = 0

    if not isinstance(dataset["seed"], int):
        raise ValueError("dataset.seed must be an integer.")

    for sector_name, sector in sectors.items():
        site_names = sector["site_names"]
        counts = sector["asset_counts_per_site"]

        if not site_names:
            raise ValueError(f"{sector_name} must contain at least one site.")

        if len(site_names) != len(set(site_names)):
            raise ValueError(f"{sector_name} contains duplicate site names.")

        if set(counts) != {"IT", "OT"}:
            raise ValueError(f"{sector_name} must define IT and OT asset counts.")

        if any(not isinstance(count, int) or count < 0 for count in counts.values()):
            raise ValueError(f"{sector_name} has invalid per-site asset counts.")

        for asset_class, count in counts.items():
            if count and not profiles.get(asset_class):
                raise ValueError(f"No profiles configured for asset class {asset_class}.")

            actual_total += len(site_names) * count

    if actual_total != expected_total:
        raise ValueError(
            f"Configured site counts produce {actual_total} assets; "
            f"dataset.asset_count is {expected_total}."
        )

    for asset_class in ("IT", "OT"):
        type_profiles = profiles.get(asset_class, [])

        if not type_profiles:
            continue

        if any(profile["weight"] <= 0 for profile in type_profiles):
            raise ValueError(f"{asset_class} profile weights must be positive.")

        for profile in type_profiles:
            if profile.get("name") not in GRANULAR_TYPES:
                raise ValueError(f"Unknown granular asset profile name: {profile.get('name')}")

            for key, value in profile.items():
                if key.endswith("_probability") and not 0 <= value <= 1:
                    raise ValueError(f"Invalid probability in {asset_class} profile: {key}")


def _weighted_profile(
    rng: random.Random,
    profiles: list[dict[str, Any]],
) -> dict[str, Any]:
    return rng.choices(
        profiles,
        weights=[profile["weight"] for profile in profiles],
        k=1,
    )[0]


def _make_asset(
    rng: random.Random,
    config: dict[str, Any],
    sector_name: str,
    site_name: str,
    asset_class: str,
    asset_number: int,
) -> Asset:
    generation = config["generation"]
    profile = _weighted_profile(rng, config["asset_profiles"][asset_class])

    # Preserve the original Week 3 random draw sequence.
    # Do not add random draws for new schema fields.
    product_version = rng.choice(profile["versions"])
    firmware_options = profile.get("firmware_versions", {}).get(product_version, [])
    firmware_version = rng.choice(firmware_options) if firmware_options else None

    criticality_level = rng.choice(profile["criticality_levels"])
    criticality_score = generation["criticality_scores"][criticality_level]

    patching_feasible = rng.random() < profile["patching_feasible_probability"]

    purdue_level = rng.choice(profile["purdue_levels"])
    zone = (
        generation["purdue_zone_map"][purdue_level]
        if asset_class == "OT"
        else rng.choice(profile["zones"])
    )

    maintenance_window = None
    if asset_class == "OT" or not patching_feasible:
        maintenance_window = rng.choice(generation["maintenance_windows"])

    site_prefix = "PU" if sector_name == "power_utility" else "BK"
    site_number = config["sectors"][sector_name]["site_names"].index(site_name) + 1
    site_id = f"{site_prefix}-{site_number:03d}"

    # These are the original random draws, in their original order.
    operating_system = (
        rng.choice(profile["operating_systems"]) if profile["operating_systems"] else None
    )
    exposure_score = rng.choice(profile["exposure_scores"])
    safety_critical = rng.random() < profile["safety_critical_probability"]
    internet_exposed = rng.random() < profile["internet_exposed_probability"]
    reachable_from_corporate_it = rng.random() < profile["reachable_from_corporate_it_probability"]
    remote_access_enabled = rng.random() < profile["remote_access_enabled_probability"]

    # New fields use a stable per-asset digest, never the main RNG.
    asset_id = f"{generation['asset_id_prefix']}{asset_number:06d}"
    digest = sha256(f"{config['dataset']['seed']}|{asset_id}".encode("utf-8")).digest()

    granular_type = GRANULAR_TYPES[profile["name"]]

    is_apache_httpd = profile["vendor"] == "Apache" and profile["product"] == "HTTP Server"

    mod_rewrite_enabled = digest[7] % 100 < 80 if is_apache_httpd else None
    unsafe_rewrite_rules_present = (
        bool(mod_rewrite_enabled and digest[8] % 100 < 45) if is_apache_httpd else None
    )

    if patching_feasible:
        patchable = "Yes"
    else:
        patchability_options = (
            "Needs vendor approval",
            "Only at planned outage",
            "No (end-of-life)",
        )
        patchable = patchability_options[digest[0] % len(patchability_options)]

    next_maintenance_window = None
    if asset_class == "OT":
        next_maintenance_window = date(2027, 1, 1) + timedelta(
            days=int.from_bytes(digest[1:5], "big") % 365
        )

    controls = IT_CONTROLS if asset_class == "IT" else OT_CONTROLS
    control_count = 1 + digest[5] % min(3, len(controls))
    control_start = digest[6] % len(controls)
    existing_controls = [
        controls[(control_start + index) % len(controls)] for index in range(control_count)
    ]

    return Asset(
        asset_id=asset_id,
        asset_name=f"{profile['name']} {asset_number:04d}",
        asset_class=asset_class,
        asset_type=granular_type,
        vendor=profile["vendor"],
        product=profile["product"],
        product_version=product_version,
        firmware_version=firmware_version,
        operating_system=operating_system,
        zone=zone,
        network_zone=zone,
        criticality_score=criticality_score,
        exposure_score=exposure_score,
        criticality_level=criticality_level,
        criticality=criticality_level,
        safety_critical=safety_critical,
        safety_impact=safety_critical,
        internet_exposed=internet_exposed,
        reachable_from_corporate_it=reachable_from_corporate_it,
        remote_access_enabled=remote_access_enabled,
        mod_rewrite_enabled=mod_rewrite_enabled,
        unsafe_rewrite_rules_present=unsafe_rewrite_rules_present,
        patching_feasible=patching_feasible,
        patchable=patchable,
        maintenance_window=maintenance_window,
        next_maintenance_window=next_maintenance_window,
        owner=f"{sector_name.replace('_', ' ').title()} Operations",
        existing_controls=existing_controls,
        sector=sector_name,
        site_id=site_id,
        site_name=site_name,
        purdue_level=purdue_level,
    )


def generate_assets(
    config_path: Path = Path("config/synthetic.yaml"),
    output_path: Path | None = None,
) -> list[Asset]:
    config = _load_config(config_path)
    _validate_config(config)

    rng = random.Random(config["dataset"]["seed"])
    assets: list[Asset] = []
    asset_number = 1

    for sector_name, sector in config["sectors"].items():
        for site_name in sector["site_names"]:
            for asset_class in ("IT", "OT"):
                count = sector["asset_counts_per_site"][asset_class]

                for _ in range(count):
                    asset = _make_asset(
                        rng=rng,
                        config=config,
                        sector_name=sector_name,
                        site_name=site_name,
                        asset_class=asset_class,
                        asset_number=asset_number,
                    )
                    assets.append(asset)
                    asset_number += 1

    if len(assets) != config["dataset"]["asset_count"]:
        raise RuntimeError(
            f"Generated {len(assets)} assets; expected {config['dataset']['asset_count']}."
        )

    if output_path is None:
        output_path = (
            Path(config["dataset"]["output_directory"]) / config["dataset"]["assets_filename"]
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = list(assets[0].model_dump(mode="json").keys())

    with output_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for asset in assets:
            writer.writerow(asset.model_dump(mode="json"))

    return assets
