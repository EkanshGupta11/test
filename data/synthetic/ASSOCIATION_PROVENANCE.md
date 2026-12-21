# Week 3 association provenance

The normal synthesis pipeline uses `config/product_cve_map.yaml`.
It does not read `findings_seed.csv` or call NVD during regeneration.

Ubuntu Server and Apache HTTP Server mappings were materialised as
explicit static CVE/version rules from the saved NVD CPE query results.
The raw NVD responses are retained under `data/synthetic/cpe_payloads/`.

The Ubuntu rules represent OS-level CPE applicability. The simulated
inventory does not include per-host Ubuntu package names or package
versions, so package-level applicability and patch-state verification
remain limitations.

The NVD-derived mappings are static and version-specific, but still
require manual applicability review to fully satisfy the execution
plan's hand-curated mapping requirement.

`findings_seed.csv` is retained as a historical frozen snapshot only.
It is not a runtime input to `make synth`.

## Saved NVD CPE review — 20 December 2026

The saved NVD payloads were evaluated against the static product-family
mappings and the CPE applicability audit.

Review worksheet results:
- 651 version-level mapping rows.
- 535 distinct CVEs.
- Apache HTTP Server: 141 version-level rows.
- Canonical Ubuntu Server: 510 version-level rows.
- All 651 rows matched a saved NVD CPE identity and a positive
  individual vulnerable-criteria version-range check.

Interpretation and limitations:
1. These are NVD CPE-level candidate associations, not manual approvals.
2. The review utility evaluates individual vulnerable CPE criteria.
   It does not fully evaluate the Boolean AND/OR logic of every NVD
   configuration tree.
3. Ubuntu OS-level CPE applicability does not establish that the
   vulnerable package is installed on a synthetic host. Installed
   package inventories are not currently modelled.
4. Apache HTTP Server CPE applicability does not establish that
   optional modules or vulnerable configurations are enabled.
5. Manual decision, reviewer, and review notes fields remain blank.
6. The saved CPE-derived mappings are static YAML data. Normal
   `make synth` execution does not perform live NVD CPE matching.

The review worksheet is an evidence and traceability artifact.
Mappings must not be represented as manually approved until their
product-specific applicability has been reviewed.

## Manually reviewed product-to-CVE rules

The generator now loads `config/manual_product_cve_map.yaml` in addition to
`config/product_cve_map.yaml`.

The manual file includes source-backed rules for:
- Cisco IOS XE and CVE-2023-20198, including the Web UI applicability conditions.
- Siemens SIMATIC S7 and CVE-2022-38465, with model-specific firmware cutoffs.
- Siemens SIMATIC WinCC and CVE-2026-59241 for version 7.5.
- Honeywell Safety Manager and CVE-2022-30315.
- Schneider Electric Modicon and CVE-2019-6841 through CVE-2019-6844,
  CVE-2019-6846 and CVE-2019-6847, with M340/M580 firmware cutoffs.
- Apache HTTP Server and CVE-2024-38474 / CVE-2026-44631.
- Microsoft Exchange Server 2019 and CVE-2026-42897.

Each rule records its review status, method and source URL in the YAML file.

## Remaining mapping limitation

The broader pre-existing CPE-derived candidate set is not automatically
considered manually reviewed. In particular, Ubuntu OS-level candidates still
lack an installed-package inventory, so the product-level applicability of
those candidates must be treated as a limitation until individually reviewed.
