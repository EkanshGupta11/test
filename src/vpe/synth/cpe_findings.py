import csv
import json
import re
import time
from pathlib import Path

import yaml
from requests.exceptions import HTTPError

from vpe.feeds.nvd import fetch_nvd_cves_by_cpe
from vpe.ingest.schemas import Finding
from vpe.synth.assets import generate_assets
from vpe.synth.findings import build_findings, write_findings

CPE_TARGETS = [
    {
        "vendor": "Canonical",
        "product": "Ubuntu Server",
        "version": "20.04",
        "cpe": "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*",
    },
    {
        "vendor": "Canonical",
        "product": "Ubuntu Server",
        "version": "22.04",
        "cpe": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*",
    },
    {
        "vendor": "Canonical",
        "product": "Ubuntu Server",
        "version": "24.04",
        "cpe": "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:lts:*:*:*",
    },
    {
        "vendor": "Apache",
        "product": "HTTP Server",
        "version": "2.4.55",
        "cpe": "cpe:2.3:a:apache:http_server:2.4.55:*:*:*:*:*:*:*",
    },
    {
        "vendor": "Apache",
        "product": "HTTP Server",
        "version": "2.4.58",
        "cpe": "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
    },
]

BASE_DIR = Path("data/synthetic")
OUTPUT_PATH = BASE_DIR / "findings_candidates.csv"
PROGRESS_PATH = BASE_DIR / "cpe_discovery_progress.json"
PAYLOAD_DIR = BASE_DIR / "cpe_payloads"
TEMP_ASSET_PATH = BASE_DIR / "_cpe_discovery_assets.csv"

MAPPING_PATH = Path("config/product_cve_map.yaml")
CONFIG_PATH = Path("config/synthetic.yaml")

PROJECT_MINIMUM = 20_000
REQUEST_INTERVAL_SECONDS = 8.0


def extract_cve_ids(payload):
    """Extract CVE IDs from an NVD response."""
    found = set()

    def visit(value, key_hint=None):
        if isinstance(value, list):
            for item in value:
                visit(item)
            return

        if not isinstance(value, dict):
            if isinstance(key_hint, str) and key_hint.startswith("CVE-"):
                found.add(key_hint)
            return

        candidate = value.get("cve_id") or value.get("id")
        if isinstance(candidate, str) and candidate.startswith("CVE-"):
            found.add(candidate)

        if isinstance(key_hint, str) and key_hint.startswith("CVE-"):
            found.add(key_hint)

        for key, child in value.items():
            if isinstance(child, (dict, list)):
                visit(child, key)

    visit(payload)
    return found


def payload_path(index, target):
    slug = re.sub(
        r"[^a-z0-9]+",
        "_",
        f"{target['vendor']}_{target['product']}_{target['version']}".lower(),
    ).strip("_")

    return PAYLOAD_DIR / f"{index:02d}_{slug}.json"


def fetch_with_retry(cpe):
    """Retry the current CPE query on NVD rate limiting."""
    for attempt in range(5):
        try:
            return fetch_nvd_cves_by_cpe(
                [cpe],
                request_interval_seconds=REQUEST_INTERVAL_SECONDS,
            )

        except HTTPError as exc:
            response = exc.response
            status = response.status_code if response is not None else None

            if status != 429 or attempt == 4:
                raise

            retry_after = response.headers.get("Retry-After") if response is not None else None

            try:
                delay = float(retry_after)
            except (TypeError, ValueError):
                delay = 60 * (attempt + 1)

            delay = max(30, min(delay, 300))

            print(f"NVD rate limit. Retrying after {delay:.0f}s (attempt {attempt + 1}/4).")
            time.sleep(delay)

    raise RuntimeError("NVD request failed after retries.")


def read_existing_candidates():
    findings = {}

    if not OUTPUT_PATH.exists():
        return findings

    with OUTPUT_PATH.open(
        "r",
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        for row in csv.DictReader(handle):
            item = Finding.model_validate(row)
            findings[(item.asset_id, item.cve_id)] = item

    return findings


def save_candidates(findings):
    write_findings(
        list(findings.values()),
        OUTPUT_PATH,
        minimum_pairs=1,
    )


def save_progress(completed):
    temporary = PROGRESS_PATH.with_suffix(".tmp")

    temporary.write_text(
        json.dumps(
            {
                "target_cpes": [item["cpe"] for item in CPE_TARGETS],
                "completed_cpes": sorted(completed),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    temporary.replace(PROGRESS_PATH)


def main():
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)

    # Generate current deterministic assets without overwriting
    # the planted Week 3 assets.csv.
    assets = generate_assets(
        CONFIG_PATH,
        TEMP_ASSET_PATH,
    )
    TEMP_ASSET_PATH.unlink(missing_ok=True)

    findings = {(item.asset_id, item.cve_id): item for item in build_findings(assets, MAPPING_PATH)}

    existing = read_existing_candidates()
    findings.update(existing)

    completed = set()

    if PROGRESS_PATH.exists():
        progress = json.loads(PROGRESS_PATH.read_text(encoding="utf-8"))

        expected_targets = [item["cpe"] for item in CPE_TARGETS]
        saved_targets = progress.get("target_cpes", [])

        if saved_targets != expected_targets:
            raise RuntimeError(
                "Discovery progress belongs to a different target list. "
                "Do not reuse it automatically."
            )

        completed = set(progress.get("completed_cpes", []))

    # Save the curated starting set before making network requests.
    save_candidates(findings)

    print("Assets loaded:", len(assets))
    print("Starting candidate pairs:", len(findings))
    print("CPE targets:", len(CPE_TARGETS))
    print("Completed targets:", len(completed))

    for index, target in enumerate(CPE_TARGETS, start=1):
        cpe = target["cpe"]
        saved_payload = payload_path(index, target)

        if cpe in completed and saved_payload.exists():
            print(f"\nSkipping completed target: {target['vendor']} {target['version']}")
            continue

        print(
            f"\nQuerying {index}/{len(CPE_TARGETS)}: "
            f"{target['vendor']} {target['product']} {target['version']}"
        )

        response = fetch_with_retry(cpe)

        # Store configurations and matched CPE metadata for review.
        saved_payload.write_text(
            json.dumps(response, indent=2, default=str),
            encoding="utf-8",
        )

        cve_ids = extract_cve_ids(response)

        matching_assets = [
            asset
            for asset in assets
            if (asset.vendor or "").casefold() == target["vendor"].casefold()
            and (asset.product or "").casefold() == target["product"].casefold()
            and str(asset.product_version) == target["version"]
        ]

        added = 0

        for asset in matching_assets:
            for cve_id in cve_ids:
                pair = (asset.asset_id, cve_id)

                if pair in findings:
                    continue

                findings[pair] = Finding(
                    finding_id=f"CPE-{asset.asset_id}-{cve_id}",
                    asset_id=asset.asset_id,
                    cve_id=cve_id,
                    patching_feasible=asset.patching_feasible,
                )
                added += 1

        # Checkpoint candidate associations and progress.
        save_candidates(findings)

        completed.add(cpe)
        save_progress(completed)

        print("NVD CVEs returned:", len(cve_ids))
        print("Matching assets:", len(matching_assets))
        print("New candidate pairs:", added)
        print("Total candidate pairs:", len(findings))
        print("Saved NVD response:", saved_payload)

        if index < len(CPE_TARGETS):
            print("Waiting before the next NVD target...")
            time.sleep(REQUEST_INTERVAL_SECONDS)

    manifest = {
        "description": (
            "Five original Ubuntu and Apache NVD CPE discovery targets. "
            "Results are review candidates, not approved mappings."
        ),
        "target_count": len(CPE_TARGETS),
        "targets": CPE_TARGETS,
    }

    (BASE_DIR / "cpe_discovery_manifest.yaml").write_text(
        yaml.safe_dump(manifest, sort_keys=False),
        encoding="utf-8",
    )

    print("\n=== DISCOVERY COMPLETE ===")
    print("Candidate pairs:", len(findings))
    print("Unique CVEs:", len({cve for _, cve in findings}))
    print("20,000-pair threshold:", len(findings) >= PROJECT_MINIMUM)
    print("Candidate file:", OUTPUT_PATH)
    print("Raw NVD responses:", PAYLOAD_DIR)


if __name__ == "__main__":
    main()
