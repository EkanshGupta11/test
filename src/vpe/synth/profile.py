import argparse
import csv
import json
import math
import re
import time
from collections import Counter
from datetime import date
from pathlib import Path

import yaml

from vpe.feeds.cache import FeedCache

DATA_DIR = Path("data/synthetic")
ASSET_PATH = DATA_DIR / "assets.csv"
FINDING_PATH = DATA_DIR / "findings.csv"
GROUND_TRUTH_PATH = DATA_DIR / "ground_truth.csv"
ENRICHMENT_PATH = DATA_DIR / "cve_enrichment.csv"
JSON_REPORT_PATH = DATA_DIR / "data_profile.json"
MARKDOWN_REPORT_PATH = DATA_DIR / "data_profile.md"

CVE_PATTERN = re.compile(r"^CVE-(\d{4})-\d+$")


def read_csv(path):
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def write_csv(path, rows):
    if not rows:
        raise RuntimeError(f"Refusing to write empty CSV: {path}")

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=list(rows[0]),
        )
        writer.writeheader()
        writer.writerows(rows)


def parse_bool(value):
    if value is None or str(value).strip().lower() in {"", "none", "null", "nan"}:
        return None

    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def parse_number(value):
    if value is None or str(value).strip().lower() in {"", "none", "null", "nan"}:
        return None

    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_published_date(value):
    if isinstance(value, date):
        return value
    if value is None:
        return None
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError:
        return None


def value_or_missing(value):
    if value is None or str(value).strip().lower() in {"", "none", "null"}:
        return "MISSING"

    return str(value).strip()


def chunks(items, size):
    for start in range(0, len(items), size):
        yield items[start : start + size]


def load_cve_enrichment(cve_ids, refresh=False):
    from requests.exceptions import HTTPError

    existing = {}
    if ENRICHMENT_PATH.exists() and not refresh:
        existing = {row["cve_id"]: row for row in read_csv(ENRICHMENT_PATH)}

    if existing and any("published_date" not in row for row in existing.values()):
        raise RuntimeError(
            "Saved enrichment predates the published_date field. "
            "Run python -m vpe.synth.profile --refresh to rebuild it."
        )

    pending = sorted(cve_ids) if refresh else sorted(set(cve_ids) - set(existing))

    if not pending:
        print(f"Using saved CVE enrichment snapshot: {ENRICHMENT_PATH}")
        return existing

    if not refresh:
        preview = ", ".join(pending[:10])
        raise RuntimeError(
            f"Offline profiling cannot continue: {len(pending)} CVEs "
            f"are missing from {ENRICHMENT_PATH}: {preview}. "
            "Run python -m vpe.synth.profile --refresh explicitly "
            "to update the snapshot."
        )

    cache = FeedCache()

    def call_with_retry(operation, description):
        for attempt in range(4):
            try:
                return operation()
            except HTTPError as exc:
                response = exc.response
                status = response.status_code if response is not None else None

                if status != 429 or attempt == 3:
                    raise

                retry_after = response.headers.get("Retry-After") if response is not None else None

                try:
                    wait_seconds = float(retry_after)
                except (TypeError, ValueError):
                    wait_seconds = 30 * (attempt + 1)

                wait_seconds = max(1, min(wait_seconds, 180))
                print(
                    f"{description}: rate limited; "
                    f"retrying in {wait_seconds:.0f}s "
                    f"(attempt {attempt + 1}/3)"
                )
                time.sleep(wait_seconds)

        raise RuntimeError(f"{description} failed after retries")

    print(f"Fetching NVD data for {len(pending)} CVEs...")

    # Important: one call lets FeedCache/NVD handle its own
    # 100-ID pagination and request-interval throttling.
    nvd_records = call_with_retry(
        lambda: cache.get_nvd_cves(
            pending,
            force_refresh=refresh,
        ),
        "NVD",
    )

    print(f"NVD records returned: {len(nvd_records)}")

    kev_catalogue = call_with_retry(
        lambda: cache.get_kev_catalogue(force_refresh=refresh),
        "CISA KEV",
    )
    kev_ids = {
        item["cveID"]
        for item in kev_catalogue.get("vulnerabilities", [])
        if isinstance(item, dict) and item.get("cveID")
    }

    epss_records = {}
    batch_list = list(chunks(pending, 50))

    for index, batch in enumerate(batch_list, start=1):
        result = call_with_retry(
            lambda batch=batch: cache.get_epss_scores(
                batch,
                force_refresh=refresh,
            ),
            f"EPSS batch {index}",
        )
        epss_records.update(result)

        # Save progress after every successful EPSS batch.
        for cve_id in batch:
            nvd = nvd_records.get(cve_id) or {}
            epss = epss_records.get(cve_id) or {}

            existing[cve_id] = {
                "cve_id": cve_id,
                "published_date": nvd.get("published_date"),
                "cvss_score": nvd.get("cvss_score"),
                "epss_score": epss.get("epss_score"),
                "epss_percentile": epss.get("epss_percentile"),
                "epss_snapshot_date": epss.get("epss_snapshot_date"),
                "kev": cve_id in kev_ids,
                "nvd_available": bool(nvd),
            }

        write_csv(
            ENRICHMENT_PATH,
            [existing[key] for key in sorted(existing)],
        )

        print(
            f"EPSS batch {index}/{len(batch_list)} complete; "
            f"saved {len(existing)} enrichment records."
        )

    return existing


def count_field(rows, field):
    return dict(sorted(Counter(value_or_missing(row.get(field)) for row in rows).items()))


def epss_bucket(value):
    if value is None:
        return "MISSING"
    if value < 0.01:
        return "0.00–<0.01"
    if value < 0.10:
        return "0.01–<0.10"
    if value < 0.50:
        return "0.10–<0.50"
    return "0.50–1.00"


def cvss_bucket(value):
    if value is None:
        return "MISSING"
    if value < 4.0:
        return "LOW (<4.0)"
    if value < 7.0:
        return "MEDIUM (4.0–6.9)"
    if value < 9.0:
        return "HIGH (7.0–8.9)"
    return "CRITICAL (9.0–10.0)"


def gini_coefficient(values):
    values = sorted(max(0, value) for value in values)
    count = len(values)
    total = sum(values)

    if count == 0 or total == 0:
        return 0.0

    weighted_sum = sum((index + 1) * value for index, value in enumerate(values))

    return 2 * weighted_sum / (count * total) - (count + 1) / count


def percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return 0

    index = max(
        0,
        min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1),
    )
    return ordered[index]


def build_profile(assets, findings, ground_truth, enrichment):
    assets_by_id = {row["asset_id"]: row for row in assets}
    cve_ids = sorted({row["cve_id"] for row in findings})
    unique_metadata = [enrichment.get(cve_id, {}) for cve_id in cve_ids]

    ot_assets = [row for row in assets if row.get("asset_class") == "OT"]

    asset_counts = {
        "total": len(assets),
        "by_class": count_field(assets, "asset_class"),
        "by_type": count_field(assets, "asset_class"),
        "by_asset_type": count_field(assets, "asset_type"),
        "by_sector": count_field(assets, "sector"),
        "by_site": count_field(assets, "site_id"),
        "by_zone": count_field(assets, "network_zone"),
        "by_purdue_level": count_field(assets, "purdue_level"),
        "by_criticality_level": count_field(assets, "criticality_level"),
        "by_product": dict(
            sorted(
                Counter(
                    (
                        f"{value_or_missing(row.get('vendor'))} | "
                        f"{value_or_missing(row.get('product'))} | "
                        f"{value_or_missing(row.get('product_version'))}"
                    )
                    for row in assets
                ).items()
            )
        ),
        "by_firmware": dict(
            sorted(
                Counter(
                    (
                        f"{value_or_missing(row.get('vendor'))} | "
                        f"{value_or_missing(row.get('product'))} | "
                        f"{value_or_missing(row.get('product_version'))} | "
                        f"{value_or_missing(row.get('firmware_version'))}"
                    )
                    for row in assets
                    if row.get("firmware_version")
                ).items()
            )
        ),
        "safety_critical": sum(parse_bool(row.get("safety_impact")) is True for row in assets),
        "missing_criticality_score": sum(
            parse_number(row.get("criticality_score")) is None for row in assets
        ),
        "missing_exposure_score": sum(
            parse_number(row.get("exposure_score")) is None for row in assets
        ),
    }

    purdue_levels = sorted(
        {int(row["purdue_level"]) for row in assets if str(row.get("purdue_level", "")).isdigit()}
    )

    zone_names = [
        value_or_missing(row.get("network_zone") or row.get("zone")).casefold() for row in assets
    ]

    network_architecture = {
        "purdue_levels_present": purdue_levels,
        "purdue_levels_missing_from_0_to_5": sorted(set(range(6)) - set(purdue_levels)),
        "dmz_asset_count": sum("dmz" in zone for zone in zone_names),
        "internet_or_edge_zone_asset_count": sum(
            "internet" in zone or "edge" in zone for zone in zone_names
        ),
    }

    ot_patchability = {
        "ot_assets": len(ot_assets),
        "patchable": sum(parse_bool(row.get("patching_feasible")) is True for row in ot_assets),
        "not_patchable": sum(
            parse_bool(row.get("patching_feasible")) is False for row in ot_assets
        ),
        "patchability_missing": sum(
            parse_bool(row.get("patching_feasible")) is None for row in ot_assets
        ),
        "planned_outage_or_shutdown": sum(
            any(
                marker in value_or_missing(row.get("maintenance_window")).casefold()
                for marker in ("planned", "outage", "shutdown", "annual")
            )
            for row in ot_assets
        ),
        "maintenance_windows": count_field(ot_assets, "maintenance_window"),
        "patchability_status": count_field(ot_assets, "patchable"),
        "assets_with_next_maintenance_window": sum(
            bool(row.get("next_maintenance_window")) for row in ot_assets
        ),
    }

    metadata_by_cve = {row.get("cve_id"): row for row in unique_metadata}

    enriched_findings = []
    for finding in findings:
        asset = assets_by_id.get(finding["asset_id"], {})
        metadata = metadata_by_cve.get(finding["cve_id"], {})

        enriched_findings.append(
            {
                **finding,
                "asset_class": asset.get("asset_class"),
                "asset_type": asset.get("asset_type"),
                "zone": asset.get("network_zone") or asset.get("zone"),
                "criticality_level": asset.get("criticality_level"),
                "published_date": metadata.get("published_date"),
                "cvss_score": metadata.get("cvss_score"),
                "epss_score": metadata.get("epss_score"),
                "kev": metadata.get("kev"),
            }
        )

    finding_count_by_asset = Counter(row["asset_id"] for row in findings)
    all_asset_finding_counts = [finding_count_by_asset.get(row["asset_id"], 0) for row in assets]
    ordered_asset_counts = sorted(
        all_asset_finding_counts,
        reverse=True,
    )
    top_10_count = max(1, math.ceil(len(assets) * 0.10))
    total_findings = len(findings)

    top_10_share = (
        sum(ordered_asset_counts[:top_10_count]) / total_findings if total_findings else 0.0
    )

    kev_unique = sum(parse_bool(row.get("kev")) is True for row in unique_metadata)
    kev_findings = sum(parse_bool(row.get("kev")) is True for row in enriched_findings)

    epss_values = {
        cve_id: parse_number(metadata_by_cve.get(cve_id, {}).get("epss_score"))
        for cve_id in cve_ids
    }
    cvss_values = {
        cve_id: parse_number(metadata_by_cve.get(cve_id, {}).get("cvss_score"))
        for cve_id in cve_ids
    }

    epss_distribution_unique = Counter(epss_bucket(value) for value in epss_values.values())
    cvss_distribution_unique = Counter(cvss_bucket(value) for value in cvss_values.values())
    epss_distribution_findings = Counter(
        epss_bucket(parse_number(row.get("epss_score"))) for row in enriched_findings
    )

    high_cvss_low_epss = {
        cve_id
        for cve_id in cve_ids
        if cvss_values[cve_id] is not None
        and epss_values[cve_id] is not None
        and cvss_values[cve_id] >= 9.0
        and epss_values[cve_id] < 0.01
    }

    medium_cvss_high_epss = {
        cve_id
        for cve_id in cve_ids
        if cvss_values[cve_id] is not None
        and epss_values[cve_id] is not None
        and 6.0 <= cvss_values[cve_id] < 7.0
        and epss_values[cve_id] >= 0.10
    }

    kev_cves = {row["cve_id"] for row in unique_metadata if parse_bool(row.get("kev")) is True}

    old_cves = set()
    legacy_cves_before_2020 = set()
    recent_cves = set()
    published_date_missing = set()
    cve_id_year_old = set()
    cve_id_year_recent = set()

    for cve_id in cve_ids:
        match = CVE_PATTERN.match(cve_id)
        if match:
            cve_id_year = int(match.group(1))
            if cve_id_year < 2015:
                cve_id_year_old.add(cve_id)
            if cve_id_year >= 2024:
                cve_id_year_recent.add(cve_id)

        metadata = metadata_by_cve.get(cve_id, {})
        published = parse_published_date(metadata.get("published_date"))

        if published is None:
            published_date_missing.add(cve_id)
            continue

        if published < date(2015, 1, 1):
            old_cves.add(cve_id)
        if published < date(2020, 1, 1):
            legacy_cves_before_2020.add(cve_id)
        if published >= date(2024, 1, 1):
            recent_cves.add(cve_id)

    ot_findings = [row for row in enriched_findings if row.get("asset_class") == "OT"]

    metadata_coverage = {
        "unique_cves": len(cve_ids),
        "nvd_available": sum(
            parse_bool(row.get("nvd_available")) is True for row in unique_metadata
        ),
        "cvss_available": sum(cvss_values[cve_id] is not None for cve_id in cve_ids),
        "epss_available": sum(epss_values[cve_id] is not None for cve_id in cve_ids),
        "published_date_available": len(cve_ids) - len(published_date_missing),
        "published_date_missing": len(published_date_missing),
    }

    cve_mix = {
        "unique_cves": len(cve_ids),
        "kev_cves": len(kev_cves),
        "kev_cve_share": (kev_unique / len(cve_ids) if cve_ids else 0.0),
        "kev_findings": kev_findings,
        "kev_finding_share": (kev_findings / total_findings if total_findings else 0.0),
        "high_cvss_at_least_9_low_epss_below_0_01": len(high_cvss_low_epss),
        "medium_cvss_6_x_high_epss_at_least_0_10": len(medium_cvss_high_epss),
        "old_cves_before_2015": len(old_cves),
        "legacy_cves_before_2020": len(legacy_cves_before_2020),
        "recent_cves_2024_onward": len(recent_cves),
        "cve_id_year_old_before_2015": len(cve_id_year_old),
        "cve_id_year_recent_2024_onward": len(cve_id_year_recent),
        "ot_findings": len(ot_findings),
        "unique_cves_on_ot_assets": len({row["cve_id"] for row in ot_findings}),
        "cvss_distribution_by_unique_cve": dict(sorted(cvss_distribution_unique.items())),
        "epss_distribution_by_unique_cve": dict(sorted(epss_distribution_unique.items())),
        "epss_distribution_by_finding": dict(sorted(epss_distribution_findings.items())),
        "metadata_coverage": metadata_coverage,
    }

    checks = {
        "at_least_1000_assets": len(assets) >= 1000,
        "at_least_20000_findings": total_findings >= 20000,
        "at_least_two_sectors": len({row.get("sector") for row in assets if row.get("sector")})
        >= 2,
        "multiple_sites": len({row.get("site_id") for row in assets if row.get("site_id")}) >= 2,
        "purdue_levels_0_to_5_present": purdue_levels == list(range(6)),
        "dmz_present": network_architecture["dmz_asset_count"] > 0,
        "internet_or_edge_zone_present": (
            network_architecture["internet_or_edge_zone_asset_count"] > 0
        ),
        "all_ot_assets_have_maintenance_windows": all(
            bool(row.get("maintenance_window")) for row in ot_assets
        ),
        "all_ot_assets_have_next_maintenance_window": all(
            bool(row.get("next_maintenance_window")) for row in ot_assets
        ),
        "all_assets_have_class_and_granular_type": all(
            row.get("asset_class") in {"IT", "OT"} and bool(row.get("asset_type")) for row in assets
        ),
        "all_assets_have_patchability_status": all(
            row.get("patchable")
            in {
                "Yes",
                "Needs vendor approval",
                "Only at planned outage",
                "No (end-of-life)",
            }
            for row in assets
        ),
        "modicon_firmware_versions_present": all(
            bool(row.get("firmware_version"))
            for row in assets
            if row.get("vendor") == "Schneider Electric" and row.get("product") == "Modicon"
        ),
        "eight_ground_truth_scenarios": len(ground_truth) == 8,
        "all_scenario_ids_present": {row.get("scenario_id") for row in ground_truth}
        == {f"S{i}" for i in range(1, 9)},
        "unique_asset_cve_pairs": len({(row["asset_id"], row["cve_id"]) for row in findings})
        == total_findings,
        "all_findings_reference_known_assets": all(
            row["asset_id"] in assets_by_id for row in findings
        ),
        "all_cve_ids_well_formed": all(CVE_PATTERN.match(cve_id) for cve_id in cve_ids),
    }

    return {
        "dataset": {
            "assets": len(assets),
            "findings": total_findings,
            "unique_asset_cve_pairs": len({(row["asset_id"], row["cve_id"]) for row in findings}),
            "unique_cves": len(cve_ids),
            "ground_truth_scenarios": len(ground_truth),
        },
        "assets": asset_counts,
        "network_architecture": network_architecture,
        "ot_patchability": ot_patchability,
        "cve_mix_and_threat_intelligence": cve_mix,
        "finding_concentration": {
            "assets_with_findings": sum(count > 0 for count in all_asset_finding_counts),
            "assets_without_findings": sum(count == 0 for count in all_asset_finding_counts),
            "median_findings_per_asset": percentile(all_asset_finding_counts, 0.50),
            "p90_findings_per_asset": percentile(all_asset_finding_counts, 0.90),
            "maximum_findings_on_one_asset": max(all_asset_finding_counts, default=0),
            "top_10_percent_asset_finding_share": round(top_10_share, 4),
            "gini_coefficient": round(gini_coefficient(all_asset_finding_counts), 4),
        },
        "checks": checks,
    }


def write_reports(profile):
    JSON_REPORT_PATH.write_text(
        json.dumps(profile, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    lines = [
        "# Week 3 Synthetic Dataset Profile",
        "",
        "## Dataset",
    ]

    for key, value in profile["dataset"].items():
        lines.append(f"- **{key}:** {value}")

    for section in (
        "assets",
        "network_architecture",
        "ot_patchability",
        "cve_mix_and_threat_intelligence",
        "finding_concentration",
        "checks",
    ):
        lines.extend(["", f"## {section.replace('_', ' ').title()}"])
        for key, value in profile[section].items():
            if isinstance(value, dict):
                lines.append(f"- **{key}:**")
                for nested_key, nested_value in value.items():
                    lines.append(f"  - {nested_key}: {nested_value}")
            else:
                lines.append(f"- **{key}:** {value}")

    MARKDOWN_REPORT_PATH.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Refresh the saved NVD, EPSS and KEV enrichment snapshot.",
    )
    args = parser.parse_args()

    for path in (ASSET_PATH, FINDING_PATH, GROUND_TRUTH_PATH):
        if not path.exists():
            raise FileNotFoundError(f"Required Week 3 file missing: {path}")

    assets = read_csv(ASSET_PATH)
    findings = read_csv(FINDING_PATH)
    ground_truth = read_csv(GROUND_TRUTH_PATH)

    cve_ids = sorted({row["cve_id"] for row in findings})
    enrichment = load_cve_enrichment(
        cve_ids,
        refresh=args.refresh,
    )

    profile = build_profile(
        assets,
        findings,
        ground_truth,
        enrichment,
    )

    config = yaml.safe_load(Path("config/synthetic.yaml").read_text(encoding="utf-8"))
    dataset_config = config["dataset"]
    profile["generator"] = {
        "seed": dataset_config["seed"],
        "configured_asset_count": dataset_config["asset_count"],
    }

    write_reports(profile)

    print("\n=== WEEK 3 DATA PROFILE ===")
    print(json.dumps(profile["dataset"], indent=2))
    print("\n=== KEY CHECKS ===")

    for name, passed in profile["checks"].items():
        print(f"{'PASS' if passed else 'REVIEW'}: {name}")

    print("\n=== FINDING CONCENTRATION ===")
    print(json.dumps(profile["finding_concentration"], indent=2))

    print("\n=== OT PATCHABILITY ===")
    print(json.dumps(profile["ot_patchability"], indent=2))

    print("\nReports written:")
    print(JSON_REPORT_PATH)
    print(MARKDOWN_REPORT_PATH)


if __name__ == "__main__":
    main()
