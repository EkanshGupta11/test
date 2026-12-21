from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import yaml

DEFAULT_MAPPING = Path("config/product_cve_map.yaml")
DEFAULT_AUDIT = Path("data/synthetic/cpe_applicability_audit.csv")
DEFAULT_OUTPUT = Path("data/synthetic/mapping_review.csv")
DEFAULT_SUMMARY = Path("data/synthetic/mapping_review_summary.json")


FIELDNAMES = [
    "vendor",
    "product",
    "cve_id",
    "affected_version",
    "family_review_status",
    "mapping_review_status",
    "mapping_method",
    "applicability_note",
    "nvd_cpe_evidence",
    "nvd_response_files",
    "audit_record_found",
    "matched_target_cpe",
    "vulnerable_same_product_criteria",
    "criteria_contains_target_version",
    "nvd_record_found",
    "nvd_payload_files_found",
    "nvd_exact_cpe_match",
    "nvd_version_range_match",
    "nvd_matching_criteria",
    "nvd_matched_cpe_names",
    "criteria",
    "published_date",
    "cvss_score",
    "review_signal",
    "manual_decision",
    "reviewer",
    "review_notes",
]


def _normalise(value: Any) -> str:
    return " ".join(str(value or "").split()).casefold()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return [str(value)]


def _as_bool(value: Any) -> bool | None:
    if value is True or _normalise(value) in {"true", "1", "yes"}:
        return True
    if value is False or _normalise(value) in {"false", "0", "no"}:
        return False
    return None


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _cpe_identity(value: str) -> tuple[str, str, str, str] | None:
    parts = value.strip().split(":")
    if len(parts) < 6:
        return None
    if parts[0].casefold() != "cpe" or parts[1] != "2.3":
        return None

    # CPE 2.3 fields: part, vendor, product, version.
    return tuple(part.casefold() for part in parts[2:6])


def _expected_products(evidence: list[str]) -> set[tuple[str, str, str]]:
    return {identity[:3] for item in evidence if (identity := _cpe_identity(item)) is not None}


def _version_key(value: str) -> tuple[tuple[int, Any], ...] | None:
    tokens = re.findall(r"\d+|[A-Za-z]+", str(value))
    if not tokens:
        return None

    result = tuple(
        (0, int(token)) if token.isdigit() else (1, token.casefold()) for token in tokens
    )

    # Ignore trailing numeric zero components: 2.4 == 2.4.0.
    while result and result[-1] == (0, 0):
        result = result[:-1]

    return result


def _compare_versions(left: str, right: str) -> int | None:
    left_key = _version_key(left)
    right_key = _version_key(right)

    if left_key is None or right_key is None:
        return None

    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def _nvd_criterion_version_match(
    match: dict[str, Any],
    vendor: str,
    product: str,
    target_version: str,
    evidence: list[str] | None = None,
) -> bool | None:
    """Evaluate one vulnerable NVD CPE criterion against a target version."""
    identity = _cpe_identity(str(match.get("criteria", "")))
    if identity is None:
        return None

    expected_products = _expected_products(evidence or [])

    if expected_products:
        if identity[:3] not in expected_products:
            return None
    elif identity[1] != _normalise(vendor) or identity[2] != _normalise(product).replace(" ", "_"):
        return None

    if _as_bool(match.get("vulnerable")) is not True:
        return None

    cpe_version = identity[3]

    if cpe_version in {"-", ""}:
        return None

    if cpe_version != "*":
        if "*" in cpe_version or "?" in cpe_version:
            return None

        comparison = _compare_versions(target_version, cpe_version)
        if comparison is None:
            return None
        if comparison != 0:
            return False

    checks = (
        ("versionStartIncluding", lambda result: result >= 0),
        ("versionStartExcluding", lambda result: result > 0),
        ("versionEndIncluding", lambda result: result <= 0),
        ("versionEndExcluding", lambda result: result < 0),
    )

    for field, predicate in checks:
        boundary = match.get(field)
        if not boundary:
            continue

        comparison = _compare_versions(target_version, str(boundary))
        if comparison is None:
            return None
        if not predicate(comparison):
            return False

    return True


def _iter_cpe_matches(value: Any):
    if isinstance(value, dict):
        if "criteria" in value and "vulnerable" in value:
            yield value

        for child in value.values():
            if isinstance(child, (dict, list)):
                yield from _iter_cpe_matches(child)

    elif isinstance(value, list):
        for child in value:
            if isinstance(child, (dict, list)):
                yield from _iter_cpe_matches(child)


def _criteria_items(value: Any) -> list[str]:
    return [item.strip() for item in str(value or "").split(";") if item.strip()]


def _audit_key(
    vendor: Any,
    product: Any,
    version: Any,
    cve_id: Any,
) -> tuple[str, str, str, str]:
    return (
        _normalise(vendor),
        _normalise(product),
        _normalise(version),
        _normalise(cve_id),
    )


def _aggregate_audit(rows: list[dict[str, Any]]) -> dict[str, Any]:
    matched_values = [_as_bool(row.get("matched_target_cpe")) for row in rows]
    matched_values = [value for value in matched_values if value is not None]

    criteria_counts = [_as_int(row.get("vulnerable_same_product_criteria")) for row in rows]

    criteria = sorted({item for row in rows for item in _criteria_items(row.get("criteria"))})

    published_dates = sorted(
        {str(row.get("published_date", "")).strip() for row in rows if row.get("published_date")}
    )

    cvss_scores = sorted(
        {
            str(row.get("cvss_score", "")).strip()
            for row in rows
            if row.get("cvss_score") not in (None, "")
        }
    )

    return {
        "matched_target_cpe": (
            True if True in matched_values else False if matched_values else None
        ),
        "vulnerable_same_product_criteria": max(
            criteria_counts,
            default=0,
        ),
        "criteria": criteria,
        "published_date": " | ".join(published_dates),
        "cvss_score": " | ".join(cvss_scores),
    }


def _load_saved_nvd_records(
    response_files: list[str],
    cve_id: str,
) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    records = []
    missing_files = []
    seen_files = set()

    for filename in response_files:
        path = Path(filename)
        if not path.is_absolute():
            path = Path.cwd() / path

        path_key = str(path.resolve()).casefold()
        if path_key in seen_files:
            continue
        seen_files.add(path_key)

        if not path.exists():
            missing_files.append(str(path))
            continue

        payload = json.loads(path.read_text(encoding="utf-8"))

        # Saved discovery payloads are dictionaries keyed by CVE ID.
        record = payload.get(cve_id) if isinstance(payload, dict) else None

        # Also support standard NVD API response payloads.
        if record is None and isinstance(payload, dict):
            for item in payload.get("vulnerabilities", []):
                candidate = item.get("cve", {})
                if candidate.get("id") == cve_id:
                    record = candidate
                    break

        if isinstance(record, dict):
            records.append((str(path), record))

    return records, missing_files


def _evaluate_saved_nvd_records(
    records: list[tuple[str, dict[str, Any]]],
    vendor: str,
    product: str,
    version: str,
    evidence: list[str],
) -> dict[str, Any]:
    matched_names = []
    criterion_results = []
    expected_products = _expected_products(evidence)

    for filename, record in records:
        matched_names.extend(str(item) for item in record.get("matched_cpe_names", []))

        for item in _iter_cpe_matches(record.get("configurations", [])):
            identity = _cpe_identity(str(item.get("criteria", "")))
            if identity is None:
                continue

            if expected_products:
                if identity[:3] not in expected_products:
                    continue
            elif identity[1] != _normalise(vendor) or identity[2] != _normalise(product).replace(
                " ", "_"
            ):
                continue

            result = _nvd_criterion_version_match(
                item,
                vendor,
                product,
                version,
                evidence,
            )
            if result is None:
                continue

            criterion_results.append(
                {
                    "source_file": filename,
                    "criteria": item.get("criteria"),
                    "vulnerable": item.get("vulnerable"),
                    "versionStartIncluding": item.get("versionStartIncluding"),
                    "versionStartExcluding": item.get("versionStartExcluding"),
                    "versionEndIncluding": item.get("versionEndIncluding"),
                    "versionEndExcluding": item.get("versionEndExcluding"),
                    "target_version_matches": result,
                }
            )

    target_identity_matches = []

    for name in matched_names:
        identity = _cpe_identity(name)
        if identity is None:
            continue

        if expected_products and identity[:3] not in expected_products:
            continue

        if not expected_products and (
            identity[1] != _normalise(vendor)
            or identity[2] != _normalise(product).replace(" ", "_")
        ):
            continue

        comparison = _compare_versions(identity[3], version)
        if comparison == 0:
            target_identity_matches.append(name)

    results = [item["target_version_matches"] for item in criterion_results]

    version_match = (
        True
        if True in results
        else False
        if results and all(value is False for value in results)
        else None
    )

    return {
        "exact_cpe_match": bool(target_identity_matches),
        "version_match": version_match,
        "matched_names": sorted(set(matched_names)),
        "target_matched_names": sorted(set(target_identity_matches)),
        "criteria": criterion_results,
    }


def build_mapping_review_rows(
    config: dict[str, Any],
    audit_rows: list[dict[str, Any]],
) -> list[dict[str, str]]:
    audit_index: dict[
        tuple[str, str, str, str],
        list[dict[str, Any]],
    ] = defaultdict(list)

    for audit_row in audit_rows:
        key = _audit_key(
            audit_row.get("target_vendor"),
            audit_row.get("target_product"),
            audit_row.get("target_version"),
            audit_row.get("cve_id"),
        )
        audit_index[key].append(audit_row)

    review_rows = []

    for family in config.get("product_families", []):
        family_status = str(family.get("mapping_review_status", ""))

        if "CPE-derived" not in family_status:
            continue

        vendor = str(family.get("vendor", ""))
        product = str(family.get("product", ""))

        for mapping in family.get("mappings", []):
            cve_id = str(mapping.get("cve_id", ""))
            versions = _as_list(mapping.get("affected_versions"))
            evidence = _as_list(mapping.get("nvd_cpe_evidence"))
            response_files = _as_list(mapping.get("nvd_response_files"))

            for version in versions:
                key = _audit_key(vendor, product, version, cve_id)
                matching_audit_rows = audit_index.get(key, [])
                audit = _aggregate_audit(matching_audit_rows)

                records, missing_files = _load_saved_nvd_records(
                    response_files,
                    cve_id,
                )

                nvd = _evaluate_saved_nvd_records(
                    records,
                    vendor,
                    product,
                    version,
                    evidence,
                )

                exact_match = nvd["exact_cpe_match"] if records else None
                version_match = nvd["version_match"] if records else None

                if not matching_audit_rows:
                    signal = "MISSING_AUDIT_RECORD"
                elif not records:
                    signal = "MISSING_NVD_PAYLOAD_RECORD"
                elif version_match is True and exact_match is True:
                    signal = "NVD_EXACT_CPE_AND_VERSION_RANGE_MATCH_MANUAL_REVIEW"
                elif version_match is True:
                    signal = "NVD_VERSION_RANGE_MATCH_WITHOUT_EXACT_QUERY_MATCH"
                elif version_match is False and exact_match is True:
                    signal = "NVD_QUERY_MATCH_CONFLICTS_WITH_VERSION_RANGE"
                elif version_match is False:
                    signal = "NVD_VERSION_OUTSIDE_VULNERABLE_RANGE"
                elif exact_match is True:
                    signal = "NVD_EXACT_CPE_MATCH_CONFIGURATION_NEEDS_REVIEW"
                else:
                    signal = "NVD_APPLICABILITY_UNRESOLVED"

                review_rows.append(
                    {
                        "vendor": vendor,
                        "product": product,
                        "cve_id": cve_id,
                        "affected_version": version,
                        "family_review_status": family_status,
                        "mapping_review_status": str(mapping.get("mapping_review_status", "")),
                        "mapping_method": str(family.get("mapping_method", "")),
                        "applicability_note": str(
                            mapping.get(
                                "applicability_note",
                                family.get("applicability_note", ""),
                            )
                        ),
                        "nvd_cpe_evidence": " | ".join(evidence),
                        "nvd_response_files": " | ".join(response_files),
                        "audit_record_found": str(bool(matching_audit_rows)).lower(),
                        "matched_target_cpe": (
                            ""
                            if audit["matched_target_cpe"] is None
                            else str(audit["matched_target_cpe"]).lower()
                        ),
                        "vulnerable_same_product_criteria": str(
                            audit["vulnerable_same_product_criteria"]
                        ),
                        "criteria_contains_target_version": (
                            "" if version_match is None else str(version_match).lower()
                        ),
                        "nvd_record_found": str(bool(records)).lower(),
                        "nvd_payload_files_found": " | ".join(filename for filename, _ in records),
                        "nvd_exact_cpe_match": (
                            "" if exact_match is None else str(exact_match).lower()
                        ),
                        "nvd_version_range_match": (
                            "" if version_match is None else str(version_match).lower()
                        ),
                        "nvd_matching_criteria": json.dumps(
                            nvd["criteria"],
                            sort_keys=True,
                        ),
                        "nvd_matched_cpe_names": " | ".join(nvd["matched_names"]),
                        "criteria": " | ".join(audit["criteria"]),
                        "published_date": audit["published_date"],
                        "cvss_score": audit["cvss_score"],
                        "review_signal": signal,
                        # These fields must be completed by a human reviewer.
                        "manual_decision": "",
                        "reviewer": "",
                        "review_notes": (
                            "Missing payload files: " + " | ".join(missing_files)
                            if missing_files
                            else ""
                        ),
                    }
                )

    return sorted(
        review_rows,
        key=lambda row: (
            row["vendor"],
            row["product"],
            row["cve_id"],
            row["affected_version"],
        ),
    )


def write_mapping_review(
    mapping_path: Path = DEFAULT_MAPPING,
    audit_path: Path = DEFAULT_AUDIT,
    output_path: Path = DEFAULT_OUTPUT,
    summary_path: Path = DEFAULT_SUMMARY,
) -> dict[str, Any]:
    config = yaml.safe_load(mapping_path.read_text(encoding="utf-8-sig"))

    with audit_path.open(
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        audit_rows = list(csv.DictReader(handle))

    rows = build_mapping_review_rows(config, audit_rows)

    # Preserve human decisions from an earlier worksheet run.
    previous_decisions = {}
    if output_path.exists():
        with output_path.open("r", newline="", encoding="utf-8-sig") as handle:
            for previous in csv.DictReader(handle):
                key = (
                    previous.get("vendor", ""),
                    previous.get("product", ""),
                    previous.get("cve_id", ""),
                    previous.get("affected_version", ""),
                )
                previous_decisions[key] = previous

    for row in rows:
        key = (
            row["vendor"],
            row["product"],
            row["cve_id"],
            row["affected_version"],
        )
        previous = previous_decisions.get(key, {})
        for field in ("manual_decision", "reviewer", "review_notes"):
            if previous.get(field):
                row[field] = previous[field]

    if not rows:
        raise ValueError("No CPE-derived mappings found. Check mapping_review_status.")

    keys = [
        (
            row["vendor"],
            row["product"],
            row["cve_id"],
            row["affected_version"],
        )
        for row in rows
    ]

    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate vendor/product/CVE/version rows in review output.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    signal_counts = Counter(row["review_signal"] for row in rows)
    family_counts = Counter(f"{row['vendor']} / {row['product']}" for row in rows)

    summary = {
        "review_rows": len(rows),
        "unique_cves": len({row["cve_id"] for row in rows}),
        "families": dict(sorted(family_counts.items())),
        "review_signal_counts": dict(sorted(signal_counts.items())),
        "manual_decisions_completed": sum(
            row["manual_decision"].upper() in {"APPROVE", "REJECT", "NEEDS_CONTEXT"}
            and bool(row["reviewer"].strip())
            and bool(row["review_notes"].strip())
            for row in rows
        ),
        "approved_decisions": sum(
            row["manual_decision"].upper() == "APPROVE"
            and bool(row["reviewer"].strip())
            and bool(row["review_notes"].strip())
            for row in rows
        ),
        "rejected_decisions": sum(
            row["manual_decision"].upper() == "REJECT"
            and bool(row["reviewer"].strip())
            and bool(row["review_notes"].strip())
            for row in rows
        ),
        "needs_context_decisions": sum(
            row["manual_decision"].upper() == "NEEDS_CONTEXT"
            and bool(row["reviewer"].strip())
            and bool(row["review_notes"].strip())
            for row in rows
        ),
        "pending_decisions": sum(
            not (
                row["manual_decision"].upper() in {"APPROVE", "REJECT", "NEEDS_CONTEXT"}
                and bool(row["reviewer"].strip())
                and bool(row["review_notes"].strip())
            )
            for row in rows
        ),
        "note": (
            "NVD CPE and version-range matches are evidence for human review, "
            "not approvals. The NVD configuration AND/OR logic and product "
            "specific conditions must be checked. Ubuntu package-level "
            "applicability is not established without installed package data."
        ),
    }

    summary_path.write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )

    print("=== MAPPING REVIEW WORKSHEET ===")
    print(json.dumps(summary, indent=2))
    print(f"\nReview CSV: {output_path}")
    print(f"Summary:    {summary_path}")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build a human-review worksheet for CPE-derived mappings."
    )
    parser.add_argument("--mapping", type=Path, default=DEFAULT_MAPPING)
    parser.add_argument("--audit", type=Path, default=DEFAULT_AUDIT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    args = parser.parse_args()

    write_mapping_review(
        mapping_path=args.mapping,
        audit_path=args.audit,
        output_path=args.output,
        summary_path=args.summary,
    )


if __name__ == "__main__":
    main()
