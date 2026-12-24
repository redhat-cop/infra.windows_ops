"""Validate Windows compliance profile discovery metadata."""

import sys
from pathlib import Path

import yaml


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def construct_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"Duplicate YAML key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_mapping,
)


def load_yaml(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.load(stream, Loader=UniqueKeyLoader)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def require_equal(actual, expected, path):
    if isinstance(expected, dict):
        require(isinstance(actual, dict), f"{path} must be a mapping")
        actual_keys = set(actual)
        expected_keys = set(expected)
        missing_keys = sorted(expected_keys - actual_keys)
        unexpected_keys = sorted(actual_keys - expected_keys)
        require(
            actual_keys == expected_keys,
            f"{path} keys mismatch; missing: {missing_keys}, "
            f"unexpected: {unexpected_keys}",
        )
        for key in expected:
            require_equal(actual[key], expected[key], f"{path}.{key}")
    elif isinstance(expected, list):
        require(
            isinstance(actual, list) and len(actual) == len(expected),
            f"{path} must be a list with {len(expected)} items",
        )
        for index, (actual_item, expected_item) in enumerate(
            zip(actual, expected)
        ):
            require_equal(actual_item, expected_item, f"{path}[{index}]")
    else:
        require(
            actual == expected,
            f"{path} expected {expected!r}, got {actual!r}",
        )


def column(field, label):
    return {"field": field, "label": label}


def export_format(key, label):
    return {"key": key, "label": label, "type": "cff_derived"}


CFF_SEVERITY_CONVERSION = {
    "high": "CAT_I",
    "medium": "CAT_II",
    "low": "CAT_III",
}


def display_config(gauge_unit, severity_map, columns, export_formats):
    return {
        "gauge_label": "compliance rate",
        "gauge_unit": gauge_unit,
        "score_formula": "compliance_rate",
        "remediation_verb": "Remediate",
        "severity_conversion": CFF_SEVERITY_CONVERSION,
        "severity_map": severity_map,
        "columns": columns,
        "export_formats": export_formats,
    }


EXPECTED_PROFILES = {
    "windows-server-stig": {
        "id": "windows-server-stig",
        "name": "Windows Server STIG",
        "framework": "DISA_STIG",
        "version": "V3R9 / V2R11 / V1R2",
        "platform": "Windows Server 2019, 2022 and 2025",
        "scanner": "scc",
        "scan_versions": {
            "2019": "V3R9",
            "2022": "V2R11",
            "2025": "V1R2",
        },
        "manual_versions": {
            "2019": "V3R9",
            "2022": "V2R11",
            "2025": "V1R4",
        },
        "report_profile_ids": {
            "2019": "stig_windows_2019",
            "2022": "stig_windows_2022",
            "2025": "stig_windows_2025",
        },
        "certification": {
            "status": "uncertified",
            "authority": "N/A",
            "validationId": "",
            "disclaimer": (
                "SCC 5.16 is not covered by NIST SCAP validation record "
                "147; results remain uncertified until the exact scanner, "
                "benchmark, and platform combination is qualified."
            ),
        },
        "platform_spec": {
            "os_family": ["Windows"],
            "os_version": ["2019", "2022", "2025"],
        },
        "display": display_config(
            "rules",
            {
                "CAT_I": "CAT I (High)",
                "CAT_II": "CAT II (Medium)",
                "CAT_III": "CAT III (Low)",
            },
            [
                column("rule_id", "Rule ID"),
                column("stig_id", "STIG ID"),
                column("title", "Title"),
                column("severity", "Severity"),
                column("status", "Status"),
                column("check_text", "Check"),
                column("fix_text", "Fix"),
            ],
            [
                export_format("csv", "Export as CSV"),
                export_format("json", "Export as JSON"),
                export_format("ckl", "Export as CKL"),
            ],
        ),
    },
    "windows-server-cis-l1": {
        "id": "windows-server-cis-l1",
        "name": "Windows Server CIS Level 1 Member Server",
        "framework": "CIS_BENCHMARK",
        "version": "v5.0.1 / v5.1.0 / v2.1.1",
        "platform": "Windows Server 2019, 2022 and 2025",
        "scanner": "infra.windows_ops.windows_manage_cis",
        "certification": {
            "status": "uncertified",
            "authority": "N/A",
            "validationId": "",
            "disclaimer": (
                "Uses maintained Windows CIS content and native checks; it "
                "is not CIS-CAT Pro and is not CIS-certified."
            ),
        },
        "platform_spec": {
            "os_family": ["Windows"],
            "os_version": ["2019", "2022", "2025"],
        },
        "display": display_config(
            "recommendations",
            {"CAT_I": "High", "CAT_II": "Medium", "CAT_III": "Low"},
            [
                column("rule_id", "CIS Recommendation"),
                column("title", "Title"),
                column("severity", "Severity"),
                column("status", "Status"),
                column("check_text", "Check"),
                column("fix_text", "Fix"),
            ],
            [
                export_format("csv", "Export as CSV"),
                export_format("json", "Export as JSON"),
            ],
        ),
    },
    "windows-server-cis-l2": {
        "id": "windows-server-cis-l2",
        "name": "Windows Server CIS Level 2 Member Server",
        "framework": "CIS_BENCHMARK",
        "version": "v5.0.1 / v5.1.0 / v2.1.1",
        "platform": "Windows Server 2019, 2022 and 2025",
        "scanner": "infra.windows_ops.windows_manage_cis",
        "certification": {
            "status": "uncertified",
            "authority": "N/A",
            "validationId": "",
            "disclaimer": (
                "Uses maintained Windows CIS content and native checks; it "
                "is not CIS-CAT Pro and is not CIS-certified. Level 2 is "
                "cumulative and includes Level 1."
            ),
        },
        "platform_spec": {
            "os_family": ["Windows"],
            "os_version": ["2019", "2022", "2025"],
        },
        "display": display_config(
            "recommendations",
            {"CAT_I": "High", "CAT_II": "Medium", "CAT_III": "Low"},
            [
                column("rule_id", "CIS Recommendation"),
                column("title", "Title"),
                column("severity", "Severity"),
                column("status", "Status"),
                column("check_text", "Check"),
                column("fix_text", "Fix"),
            ],
            [
                export_format("csv", "Export as CSV"),
                export_format("json", "Export as JSON"),
            ],
        ),
    },
}


def expected_pattern(
    version,
    name,
    display_name,
    description,
    tags,
    frameworks,
    manual_frameworks=None,
):
    pattern = {
        "name": name,
        "display_name": display_name,
        "version": version,
        "description": description,
        "domain": "security",
        "tags": tags,
        "applicable_os": [
            "Windows Server 2019",
            "Windows Server 2022",
            "Windows Server 2025",
        ],
        "frameworks": frameworks,
        "source": "infra.windows_ops",
        "platform": {
            "os_family": ["Windows"],
            "os_version": ["2019", "2022", "2025"],
        },
    }
    if manual_frameworks is not None:
        pattern["manual_frameworks"] = manual_frameworks
    return pattern


def expected_patterns(version):
    return {
        "compliance_stig": expected_pattern(
            version,
            "compliance-windows-stig",
            "Windows Server STIG Compliance Pipeline",
            (
                "End-to-end Windows DISA STIG assessment, normalization and "
                "reporting pipeline for Windows Server 2019, 2022 and 2025."
            ),
            ["compliance", "windows", "security", "stig"],
            ["DISA STIG V3R9", "DISA STIG V2R11", "DISA STIG V1R2"],
            [
                "DISA STIG V3R9",
                "DISA STIG V2R11",
                "DISA STIG V1R4",
            ],
        ),
        "compliance_cis_l1": expected_pattern(
            version,
            "compliance-windows-cis-l1",
            "Windows Server CIS Level 1 Compliance Pipeline",
            (
                "End-to-end Windows CIS Level 1 Member Server assessment, "
                "normalization and reporting pipeline for Windows Server "
                "2019, 2022 and 2025."
            ),
            ["compliance", "windows", "security", "cis"],
            [
                "CIS Benchmark Level 1 v5.0.1",
                "CIS Benchmark Level 1 v5.1.0",
                "CIS Benchmark Level 1 v2.1.1",
            ],
        ),
        "compliance_cis_l2": expected_pattern(
            version,
            "compliance-windows-cis-l2",
            "Windows Server CIS Level 2 Compliance Pipeline",
            (
                "End-to-end cumulative Windows CIS Level 2 Member Server "
                "assessment, normalization and reporting pipeline for "
                "Windows Server 2019, 2022 and 2025."
            ),
            ["compliance", "windows", "security", "cis"],
            [
                "CIS Benchmark Level 2 v5.0.1",
                "CIS Benchmark Level 2 v5.1.0",
                "CIS Benchmark Level 2 v2.1.1",
            ],
        ),
    }


def validate_display_severity_conversion(profile):
    display = profile["display"]
    conversion = display["severity_conversion"]
    require(
        set(conversion) == {"high", "medium", "low"},
        "display.severity_conversion must cover CFF severities",
    )
    require(
        set(conversion.values()) == set(display["severity_map"]),
        "display.severity_conversion must match display.severity_map keys",
    )


def validate_stig_profile_mappings(profile):
    os_versions = set(profile["platform_spec"]["os_version"])
    for field in ("scan_versions", "manual_versions", "report_profile_ids"):
        require(
            set(profile[field]) == os_versions,
            f"{field} must cover every supported OS version",
        )
    require(
        profile["report_profile_ids"]
        == {
            "2019": "stig_windows_2019",
            "2022": "stig_windows_2022",
            "2025": "stig_windows_2025",
        },
        "STIG report profile IDs must preserve the emitted CFF IDs",
    )


def main(root):
    root = Path(root)
    galaxy = load_yaml(root / "galaxy.yml")
    version = galaxy.get("version")
    require(
        isinstance(version, str) and version,
        "galaxy.yml must define a nonempty string version",
    )

    document = load_yaml(root / "meta" / "compliance-profile.yml")
    require(
        isinstance(document, dict) and set(document) == {"profiles"},
        "compliance-profile.yml must contain only the profiles mapping",
    )
    profiles = document["profiles"]
    require(
        isinstance(profiles, list) and len(profiles) == len(EXPECTED_PROFILES),
        "Profile metadata must define exactly three profiles",
    )

    profile_ids = [profile.get("id") for profile in profiles]
    require(
        set(profile_ids) == set(EXPECTED_PROFILES),
        f"Unexpected profile IDs: {profile_ids}",
    )
    require(
        len(profile_ids) == len(set(profile_ids)),
        "Profile IDs must be unique",
    )

    for profile in profiles:
        profile_id = profile["id"]
        require_equal(
            profile,
            EXPECTED_PROFILES[profile_id],
            f"profiles[{profile_id}]",
        )
        validate_display_severity_conversion(profile)
        if profile_id == "windows-server-stig":
            validate_stig_profile_mappings(profile)

    patterns = expected_patterns(version)
    for directory, expected in patterns.items():
        path = root / "extensions" / "patterns" / directory / "metadata.yml"
        require(path.is_file(), f"Missing pattern metadata: {path}")
        pattern = load_yaml(path)
        require_equal(pattern, expected, f"patterns[{directory}]")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate_metadata.py COLLECTION_ROOT")
    main(sys.argv[1])
