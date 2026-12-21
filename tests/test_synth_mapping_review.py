import json

from vpe.synth.mapping_review import (
    _nvd_criterion_version_match,
    build_mapping_review_rows,
)


def test_mapping_review_expands_each_affected_version(tmp_path):
    response_path = tmp_path / "saved-response.json"

    response_record = {
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": ("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"),
                                "versionStartIncluding": "2.4.55",
                                "versionEndIncluding": "2.4.58",
                            }
                        ],
                    }
                ]
            }
        ],
        "matched_cpe_names": [
            "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
        ],
    }

    response_path.write_text(
        json.dumps({"CVE-2024-12345": response_record}),
        encoding="utf-8",
    )

    config = {
        "product_families": [
            {
                "vendor": "Apache",
                "product": "HTTP Server",
                "mapping_review_status": (
                    "CPE-derived; manual applicability review remains required."
                ),
                "mapping_method": "Saved NVD CPE evidence.",
                "mappings": [
                    {
                        "cve_id": "CVE-2024-12345",
                        "mapping_review_status": "requires_manual_review",
                        "affected_versions": ["2.4.55", "2.4.58"],
                        "nvd_cpe_evidence": [
                            "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*",
                            "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
                        ],
                        "nvd_response_files": [str(response_path)],
                    }
                ],
            }
        ]
    }

    audit_rows = [
        {
            "target_vendor": "Apache",
            "target_product": "HTTP Server",
            "target_version": version,
            "cve_id": "CVE-2024-12345",
            "matched_target_cpe": "True",
            "vulnerable_same_product_criteria": "1",
            "criteria": (f"cpe:2.3:a:apache:http_server:{version}:*:*:*:*:*:*:*"),
            "published_date": "2024-01-01",
            "cvss_score": "8.1",
        }
        for version in ("2.4.55", "2.4.58")
    ]

    rows = build_mapping_review_rows(config, audit_rows)

    assert len(rows) == 2
    assert {row["affected_version"] for row in rows} == {
        "2.4.55",
        "2.4.58",
    }
    assert all(row["audit_record_found"] == "true" for row in rows)
    assert all(row["matched_target_cpe"] == "true" for row in rows)
    assert all(row["nvd_record_found"] == "true" for row in rows)
    assert all(row["nvd_exact_cpe_match"] == "true" for row in rows)
    assert all(row["nvd_version_range_match"] == "true" for row in rows)
    assert all(
        row["review_signal"] == "NVD_EXACT_CPE_AND_VERSION_RANGE_MATCH_MANUAL_REVIEW"
        for row in rows
    )
    assert all(row["manual_decision"] == "" for row in rows)


def test_mapping_review_flags_missing_audit_record():
    config = {
        "product_families": [
            {
                "vendor": "Canonical",
                "product": "Ubuntu Server",
                "mapping_review_status": (
                    "CPE-derived; manual applicability review remains required."
                ),
                "mappings": [
                    {
                        "cve_id": "CVE-2024-12345",
                        "affected_versions": ["22.04"],
                        "nvd_cpe_evidence": [
                            "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"
                        ],
                        "nvd_response_files": ["missing-response.json"],
                    }
                ],
            }
        ]
    }

    rows = build_mapping_review_rows(config, [])

    assert len(rows) == 1
    assert rows[0]["audit_record_found"] == "false"
    assert rows[0]["review_signal"] == "MISSING_AUDIT_RECORD"
    assert rows[0]["manual_decision"] == ""


def test_nvd_inclusive_version_bounds():
    criterion = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "2.4.0",
        "versionEndIncluding": "2.4.55",
    }

    assert _nvd_criterion_version_match(criterion, "Apache", "HTTP Server", "2.4.55") is True

    assert _nvd_criterion_version_match(criterion, "Apache", "HTTP Server", "2.4.56") is False


def test_nvd_exclusive_version_bounds():
    criterion = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "2.4.30",
        "versionEndExcluding": "2.4.58",
    }

    assert _nvd_criterion_version_match(criterion, "Apache", "HTTP Server", "2.4.55") is True

    assert _nvd_criterion_version_match(criterion, "Apache", "HTTP Server", "2.4.58") is False


def test_ubuntu_display_name_uses_saved_cpe_identity(tmp_path):
    response_path = tmp_path / "ubuntu-response.json"

    response_record = {
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": ("cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"),
                                "versionStartIncluding": "20.04",
                                "versionEndIncluding": "20.04",
                            }
                        ],
                    }
                ]
            }
        ],
        "matched_cpe_names": ["cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*"],
    }

    response_path.write_text(
        json.dumps({"CVE-2024-12345": response_record}),
        encoding="utf-8",
    )

    config = {
        "product_families": [
            {
                "vendor": "Canonical",
                "product": "Ubuntu Server",
                "mapping_review_status": (
                    "CPE-derived; manual applicability review remains required."
                ),
                "mapping_method": "Saved NVD CPE evidence.",
                "mappings": [
                    {
                        "cve_id": "CVE-2024-12345",
                        "mapping_review_status": "requires_manual_review",
                        "affected_versions": ["20.04"],
                        "nvd_cpe_evidence": [
                            "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*"
                        ],
                        "nvd_response_files": [str(response_path)],
                    }
                ],
            }
        ]
    }

    audit_rows = [
        {
            "target_vendor": "Canonical",
            "target_product": "Ubuntu Server",
            "target_version": "20.04",
            "cve_id": "CVE-2024-12345",
            "matched_target_cpe": "True",
            "vulnerable_same_product_criteria": "1",
            "criteria": ("cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*"),
            "published_date": "2024-01-01",
            "cvss_score": "8.1",
        }
    ]

    rows = build_mapping_review_rows(config, audit_rows)

    assert len(rows) == 1
    assert rows[0]["nvd_record_found"] == "true"
    assert rows[0]["nvd_exact_cpe_match"] == "true"
    assert rows[0]["nvd_version_range_match"] == "true"
    assert rows[0]["review_signal"] == ("NVD_EXACT_CPE_AND_VERSION_RANGE_MATCH_MANUAL_REVIEW")
    assert rows[0]["manual_decision"] == ""
