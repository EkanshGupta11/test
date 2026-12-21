import bz2
import csv
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

from vpe.ingest.schemas import Finding

SYNTHETIC_VULNERABLE_VERSION = "0~vpe-week3"
RELEASES = {
    "focal": "20.04",
    "jammy": "22.04",
    "noble": "24.04",
}
OVAL_SOURCE = "Canonical Ubuntu CVE OVAL"


def _tag(node):
    return node.tag.rsplit("}", 1)[-1]


def _descendants(node, name):
    return [item for item in node.iter() if _tag(item) == name]


def _debian_order(char):
    if char == "":
        return 0
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_revision(left, right):
    i = 0
    j = 0

    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (
            j < len(right) and not right[j].isdigit()
        ):
            a = left[i] if i < len(left) and not left[i].isdigit() else ""
            b = right[j] if j < len(right) and not right[j].isdigit() else ""

            if a != b:
                return _debian_order(a) - _debian_order(b)

            if a:
                i += 1
            if b:
                j += 1

        a_start = i
        b_start = j

        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1

        a = left[a_start:i].lstrip("0")
        b = right[b_start:j].lstrip("0")

        if len(a) != len(b):
            return len(a) - len(b)

        if a != b:
            return 1 if a > b else -1

    return 0


def debian_version_compare(left, right):
    """Compare Debian package versions using epoch, upstream and revision."""
    left = str(left).strip()
    right = str(right).strip()

    def split_version(value):
        epoch = 0
        if ":" in value:
            possible_epoch, remainder = value.split(":", 1)
            if possible_epoch.isdigit():
                epoch = int(possible_epoch)
                value = remainder

        if "-" in value:
            upstream, revision = value.rsplit("-", 1)
        else:
            upstream, revision = value, "0"

        return epoch, upstream, revision

    left_epoch, left_upstream, left_revision = split_version(left)
    right_epoch, right_upstream, right_revision = split_version(right)

    if left_epoch != right_epoch:
        return left_epoch - right_epoch

    upstream_result = _compare_revision(left_upstream, right_upstream)
    if upstream_result:
        return upstream_result

    return _compare_revision(left_revision, right_revision)


def parse_oval_root(root, release, target_cves):
    """Extract confirmed dpkg package rules with an explicit fixed version."""
    by_id = {node.attrib["id"]: node for node in root.iter() if node.attrib.get("id")}

    rules = {}
    target_cves = set(target_cves)

    for definition in root.iter():
        if _tag(definition) != "definition":
            continue

        cves = {
            node.attrib.get("ref_id")
            for node in _descendants(definition, "reference")
            if node.attrib.get("source", "").upper() == "CVE"
        } & target_cves

        if not cves:
            continue

        for criterion in _descendants(definition, "criterion"):
            comment = criterion.attrib.get("comment", "")
            if "has been fixed" not in comment.casefold():
                continue

            source_match = re.search(
                r"([A-Za-z0-9][A-Za-z0-9+_.:-]*)\s+source package in ",
                comment,
                re.IGNORECASE,
            )
            if not source_match:
                continue

            source_package = source_match.group(1)
            test = by_id.get(criterion.attrib.get("test_ref"))

            if test is None or _tag(test) != "dpkginfo_test":
                continue

            binary_packages = set()
            fixed_versions = []

            for object_element in _descendants(test, "object"):
                object_node = by_id.get(object_element.attrib.get("object_ref"))
                if object_node is None:
                    continue

                for name_node in _descendants(object_node, "name"):
                    variable_id = name_node.attrib.get("var_ref")

                    if variable_id:
                        variable = by_id.get(variable_id)
                        if variable is None:
                            continue

                        for value_node in _descendants(variable, "value"):
                            if value_node.text and value_node.text.strip():
                                binary_packages.add(value_node.text.strip())

                    elif name_node.text and name_node.text.strip():
                        binary_packages.add(name_node.text.strip())

            for state_element in _descendants(test, "state"):
                state = by_id.get(state_element.attrib.get("state_ref"))
                if state is None:
                    continue

                for evr in _descendants(state, "evr"):
                    if (
                        evr.text
                        and evr.text.strip()
                        and evr.attrib.get("operation", "").casefold() == "less than"
                    ):
                        fixed_versions.append(evr.text.strip())

            if not binary_packages or not fixed_versions:
                continue

            fixed_version = fixed_versions[0]

            for cve_id in cves:
                for binary_package in binary_packages:
                    rule = {
                        "release": release,
                        "cve_id": cve_id,
                        "source_package": source_package,
                        "binary_package": binary_package,
                        "fixed_version": fixed_version,
                        "version_operation": "less than",
                        "source": OVAL_SOURCE,
                        "evidence": comment,
                    }

                    key = (
                        release,
                        cve_id,
                        source_package,
                        binary_package,
                        fixed_version,
                    )
                    rules[key] = rule

    return sorted(
        rules.values(),
        key=lambda row: (
            row["release"],
            row["cve_id"],
            row["binary_package"],
            row["fixed_version"],
        ),
    )


def load_ubuntu_oval_rules(
    target_cves,
    oval_dir=Path("data/cache/ubuntu_oval"),
    output_path=Path("data/synthetic/ubuntu_oval_rules.json"),
):
    """Load a committed rule snapshot or build one from Canonical OVAL feeds."""
    target_cves = set(target_cves)

    if output_path.exists():
        saved = json.loads(output_path.read_text(encoding="utf-8"))
        saved_targets = set(saved.get("target_cves", []))

        if target_cves.issubset(saved_targets):
            rules = [row for row in saved.get("rules", []) if row["cve_id"] in target_cves]
            if rules:
                print(f"Using saved Canonical OVAL rules: {len(rules):,}")
                return rules

    all_rules = []

    for release in RELEASES:
        path = Path(oval_dir) / f"com.ubuntu.{release}.cve.oval.xml.bz2"

        if not path.exists():
            raise FileNotFoundError(
                f"Missing Canonical OVAL feed: {path}. "
                "Download the official release feed before generating Week 3."
            )

        print(f"Parsing Canonical OVAL: {release}")
        with bz2.open(path, "rb") as stream:
            root = ET.parse(stream).getroot()

        all_rules.extend(parse_oval_root(root, release, target_cves))

    if not all_rules:
        raise RuntimeError(
            "No fixed-version Ubuntu package rules were extracted for the dataset CVEs."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": OVAL_SOURCE,
        "source_url": "https://security-metadata.canonical.com/oval/",
        "target_cves": sorted(target_cves),
        "rule_count": len(all_rules),
        "rules": all_rules,
    }
    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    print(f"Saved Canonical OVAL rules: {len(all_rules):,}")
    return all_rules


def _workload_role(asset):
    """Assign a deterministic synthetic server workload by sector."""
    sector = str(getattr(asset, "sector", "") or "").casefold()

    if sector == "banking":
        weights = (
            ("web", 25),
            ("database", 30),
            ("identity", 15),
            ("application", 15),
            ("operations", 10),
            ("mail", 5),
        )
    else:
        weights = (
            ("web", 10),
            ("database", 10),
            ("identity", 20),
            ("application", 20),
            ("operations", 35),
            ("mail", 5),
        )

    digest = hashlib.sha256(f"week3-workload|{asset.asset_id}|{sector}".encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") % 100

    cumulative = 0
    for role, weight in weights:
        cumulative += weight
        if bucket < cumulative:
            return role

    return weights[-1][0]


def write_package_inventory(
    assets,
    rules,
    output_path=Path("data/synthetic/ubuntu_package_inventory.csv"),
):
    """Generate deterministic, role-specific synthetic Ubuntu inventories."""
    from functools import cmp_to_key

    role_tokens = {
        "web": (
            "apache",
            "nginx",
            "php",
            "node",
            "tomcat",
            "uwsgi",
            "gunicorn",
            "django",
            "flask",
            "ruby",
        ),
        "database": (
            "postgres",
            "mysql",
            "maria",
            "mongodb",
            "mongo",
            "redis",
            "memcached",
            "sqlite",
            "libpq",
            "odbc",
        ),
        "identity": (
            "samba",
            "winbind",
            "sssd",
            "ldap",
            "krb",
            "kerberos",
            "realmd",
            "nss",
            "pam",
            "bind9",
        ),
        "application": (
            "python",
            "perl",
            "java",
            "openjdk",
            "node",
            "git",
            "curl",
            "wget",
            "libxml",
            "libcurl",
            "ruby",
        ),
        "operations": (
            "openssh",
            "openvpn",
            "rsyslog",
            "audit",
            "logrotate",
            "zabbix",
            "nagios",
            "prometheus",
            "telegraf",
            "collectd",
            "snmp",
            "systemd",
            "sysstat",
        ),
        "mail": (
            "netqmail",
            "postfix",
            "exim",
            "dovecot",
            "courier",
            "qmail",
            "sendmail",
            "mailutils",
            "procmail",
        ),
    }

    core_prefixes = (
        "apt",
        "bash",
        "ca-certificates",
        "coreutils",
        "cron",
        "curl",
        "dpkg",
        "findutils",
        "grep",
        "gzip",
        "hostname",
        "iproute",
        "iputils",
        "libc",
        "libgcc",
        "libpam",
        "libssl",
        "libsystemd",
        "libudev",
        "libxml",
        "login",
        "logrotate",
        "openssh",
        "openssl",
        "passwd",
        "perl-base",
        "procps",
        "python3",
        "rsyslog",
        "sed",
        "sudo",
        "systemd",
        "tar",
        "tzdata",
        "ubuntu-keyring",
        "util-linux",
        "wget",
        "xz-utils",
        "zlib",
    )

    rules_by_package = defaultdict(list)
    for rule in rules:
        rules_by_package[(rule["release"], rule["binary_package"])].append(rule)

    fixed_version_by_package = {}
    package_rank_by_release = {}

    for release in RELEASES:
        package_names = sorted(
            {package for rule_release, package in rules_by_package if rule_release == release}
        )

        ranked = sorted(
            package_names,
            key=lambda package: (
                -len({rule["cve_id"] for rule in rules_by_package[(release, package)]}),
                package,
            ),
        )

        core = [package for package in ranked if package.casefold().startswith(core_prefixes)]
        remaining = [package for package in ranked if package not in set(core)]

        # Common server foundation is prioritized; the additional
        # package cohort is selected deterministically from OVAL evidence.
        package_rank_by_release[release] = core + remaining

        for package in package_names:
            thresholds = {
                rule["fixed_version"]
                for rule in rules_by_package[(release, package)]
                if rule.get("fixed_version")
            }

            if not thresholds:
                continue

            earliest_fix = min(
                thresholds,
                key=cmp_to_key(debian_version_compare),
            )

            # A Debian-version suffix sorts immediately before the
            # authoritative fixed version. This is an explicit synthetic
            # pre-fix baseline, not a claimed published Ubuntu version.
            installed_version = f"{earliest_fix}~vpe1"

            if debian_version_compare(installed_version, earliest_fix) >= 0:
                raise RuntimeError(
                    f"Cannot construct a pre-fix version for {release}/{package}: {earliest_fix}"
                )

            fixed_version_by_package[(release, package)] = installed_version

    ubuntu_assets = []

    for asset in assets:
        vendor = str(getattr(asset, "vendor", "") or "").casefold()
        product = str(getattr(asset, "product", "") or "").casefold()

        if vendor != "canonical" or product != "ubuntu server":
            continue

        release = next(
            (name for name, version in RELEASES.items() if str(asset.product_version) == version),
            None,
        )

        if release is None:
            raise RuntimeError(
                f"Unsupported Ubuntu release on {asset.asset_id}: {asset.product_version}"
            )

        ubuntu_assets.append((asset, release, _workload_role(asset)))

    if not ubuntu_assets:
        raise RuntimeError("No Ubuntu assets found for package inventory.")

    focal_assets = sorted(
        (item for item in ubuntu_assets if item[1] == "focal"),
        key=lambda item: item[0].asset_id,
    )
    if not focal_assets:
        raise RuntimeError("Cannot create the old-CVE mail scenario: no Focal assets.")

    mail_asset_id = focal_assets[0][0].asset_id
    ubuntu_assets = [
        (asset, release, "mail" if asset.asset_id == mail_asset_id else role)
        for asset, release, role in ubuntu_assets
    ]

    # Role-specific supplements are drawn only from package names present
    # in the corresponding Canonical release's OVAL data.
    role_packages = {}

    for release in RELEASES:
        ranked = package_rank_by_release[release]

        for role, tokens in role_tokens.items():
            candidates = [
                package
                for package in ranked
                if any(token in package.casefold() for token in tokens)
            ]
            role_packages[(release, role)] = candidates

    focal_old_rule_packages = {
        rule["binary_package"]
        for rule in rules
        if rule["release"] == "focal" and rule["cve_id"] == "CVE-2005-1513"
    }
    if not focal_old_rule_packages:
        raise RuntimeError(
            "Canonical OVAL has no fixed-version binary package rule for CVE-2005-1513 on Focal."
        )

    role_packages[("focal", "mail")] = sorted(
        set(role_packages[("focal", "mail")]) | focal_old_rule_packages
    )

    def make_asset_packages(common_count):
        result = {}

        for asset, release, role in ubuntu_assets:
            common = [
                package
                for package in package_rank_by_release[release]
                if (
                    package.casefold().startswith(core_prefixes)
                    or not any(
                        token in package.casefold()
                        for tokens in role_tokens.values()
                        for token in tokens
                    )
                )
                and not (release == "focal" and package in focal_old_rule_packages)
            ][:common_count]
            role_specific = role_packages[(release, role)]

            selected = set(common)
            selected.update(package for package in role_specific[:70] if package not in selected)

            result[asset.asset_id] = (
                release,
                role,
                sorted(selected),
            )

        return result

    def count_expected_pairs(asset_packages):
        pairs = set()

        for asset, release, _role in ubuntu_assets:
            _, _, packages = asset_packages[asset.asset_id]

            for package in packages:
                installed = fixed_version_by_package.get((release, package))
                if not installed:
                    continue

                for rule in rules_by_package[(release, package)]:
                    if (
                        debian_version_compare(
                            installed,
                            rule["fixed_version"],
                        )
                        < 0
                    ):
                        pairs.add((asset.asset_id, rule["cve_id"]))

        return pairs

    # Increase the shared server baseline in small deterministic steps
    # until the package-level dataset has a 10% margin over the minimum.
    target_pairs = 22_000
    common_count = 50
    maximum_common = max(len(package_rank_by_release[release]) for release in RELEASES)

    while True:
        asset_packages = make_asset_packages(common_count)
        expected_pairs = count_expected_pairs(asset_packages)

        print(
            f"Ubuntu profile check: common_packages={common_count}, "
            f"unique_asset_cve_pairs={len(expected_pairs):,}"
        )

        if len(expected_pairs) >= target_pairs:
            break

        if common_count >= maximum_common:
            raise RuntimeError(
                f"Role-based Ubuntu inventories generated only "
                f"{len(expected_pairs):,} pairs; target is {target_pairs:,}."
            )

        common_count = min(common_count + 10, maximum_common)

    rows = []
    role_counts = defaultdict(int)
    release_counts = defaultdict(int)

    for asset, release, role in ubuntu_assets:
        _, _, packages = asset_packages[asset.asset_id]

        role_counts[role] += 1
        release_counts[release] += 1

        for package in packages:
            installed_version = fixed_version_by_package.get((release, package))
            if not installed_version:
                continue

            rows.append(
                {
                    "asset_id": asset.asset_id,
                    "release": release,
                    "workload_role": role,
                    "package_name": package,
                    "installed_version": installed_version,
                    "version_origin": "synthetic_pre_fix_derived_from_oval_threshold",
                    "package_source": OVAL_SOURCE,
                }
            )

    if len(rows) == 0:
        raise RuntimeError("Role-based Ubuntu inventory is empty.")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    provenance = Path("data/synthetic/UBUNTU_OVAL_PROVENANCE.md")
    provenance.write_text(
        "# Ubuntu package inventory provenance\n\n"
        "Package names, release applicability and fixed-version thresholds "
        "are extracted from Canonical Ubuntu CVE OVAL feeds for Focal, "
        "Jammy and Noble.\n\n"
        "The inventory uses deterministic workload profiles for web, "
        "database, identity, application and operations servers. The "
        "profile assignment is synthetic and is not a claim about a real "
        "host's installed software.\n\n"
        "For each package, the synthetic installed version is derived as "
        "the earliest applicable OVAL fixed version followed by `~vpe1`. "
        "This sorts below that fix threshold under Debian version ordering. "
        "It is explicitly a synthetic pre-fix baseline, not a published "
        "Ubuntu package version.\n\n"
        "Only the package names selected for an asset's workload profile "
        "are used to generate Ubuntu findings. Uncertain OVAL rules without "
        "an explicit fixed version are excluded.\n",
        encoding="utf-8",
    )

    print("Ubuntu assets by release:", dict(release_counts))
    print("Ubuntu assets by workload role:", dict(role_counts))
    print("Ubuntu package inventory rows:", len(rows))
    print("Expected unique Ubuntu asset-CVE pairs:", len(expected_pairs))

    return rows


def build_ubuntu_package_findings(
    assets,
    rules,
    inventory_path=Path("data/synthetic/ubuntu_package_inventory.csv"),
    existing_findings=None,
    first_finding_number=1,
):
    """Generate unique findings from installed packages and OVAL thresholds."""
    existing_findings = existing_findings or []
    seen_pairs = {(item.asset_id, item.cve_id) for item in existing_findings}

    assets_by_id = {asset.asset_id: asset for asset in assets}
    rules_by_package = defaultdict(list)

    for rule in rules:
        rules_by_package[(rule["release"], rule["binary_package"])].append(rule)

    findings = []
    next_number = first_finding_number

    with Path(inventory_path).open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as handle:
        inventory = csv.DictReader(handle)

        for package_row in inventory:
            asset = assets_by_id.get(package_row["asset_id"])
            if asset is None:
                raise RuntimeError(
                    f"Package inventory references unknown asset {package_row['asset_id']}."
                )

            release = package_row["release"]
            package_name = package_row["package_name"]
            installed_version = package_row["installed_version"]

            for rule in rules_by_package.get((release, package_name), []):
                if (
                    debian_version_compare(
                        installed_version,
                        rule["fixed_version"],
                    )
                    >= 0
                ):
                    continue

                pair = (asset.asset_id, rule["cve_id"])
                if pair in seen_pairs:
                    continue

                seen_pairs.add(pair)

                digest = hashlib.sha256(
                    f"{asset.asset_id}|{rule['cve_id']}".encode("utf-8")
                ).digest()
                first_seen = date(2024, 1, 1) + timedelta(
                    days=int.from_bytes(digest[:4], "big") % 900
                )

                findings.append(
                    Finding(
                        finding_id=f"FND-{next_number:07d}",
                        asset_id=asset.asset_id,
                        cve_id=rule["cve_id"],
                        detection_source="scanner",
                        first_seen=first_seen,
                        status="open",
                        proof=(
                            f"{OVAL_SOURCE}; release={release}; "
                            f"package={package_name}; "
                            f"installed={installed_version}; "
                            f"fixed={rule['fixed_version']}; "
                            f"workload_role={package_row.get('workload_role', 'unknown')}; "
                            "synthetic vulnerable baseline"
                        ),
                        patching_feasible=getattr(
                            asset,
                            "patching_feasible",
                            None,
                        ),
                    )
                )

                next_number += 1

    print("Ubuntu OVAL package findings:", len(findings))
    return findings
