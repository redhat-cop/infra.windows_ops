"""Validate the collection's compliance profile discovery metadata."""

import sys
from pathlib import Path

import yaml


EXPECTED_PROFILE_IDS = {
    "windows-server-stig",
    "windows-server-cis-l1",
    "windows-server-cis-l2",
}
EXPECTED_WINDOWS_VERSIONS = {"2019", "2022", "2025"}
REQUIRED_IDENTITY_FIELDS = (
    "id",
    "name",
    "framework",
    "version",
    "platform",
    "scanner",
)


def load_yaml(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def validate_profile(profile):
    missing = [field for field in REQUIRED_IDENTITY_FIELDS if not profile.get(field)]
    if missing:
        raise AssertionError(f"Profile metadata is missing fields: {missing}")

    if not profile.get("certification", {}).get("status"):
        raise AssertionError("Profile metadata is missing certification.status")
    if not profile.get("display", {}).get("gauge_unit"):
        raise AssertionError("Profile metadata is missing display.gauge_unit")

    platform = profile.get("platform_spec", {})
    if platform.get("os_family") != ["Windows"]:
        raise AssertionError("Profile platform_spec.os_family must be Windows only")
    if set(platform.get("os_version", [])) != EXPECTED_WINDOWS_VERSIONS:
        raise AssertionError("Profile platform_spec.os_version must cover 2019/2022/2025")

    columns = [column.get("field") for column in profile["display"].get("columns", [])]
    required_columns = {"rule_id", "title", "severity", "status", "check_text", "fix_text"}
    if not required_columns.issubset(columns):
        raise AssertionError(f"Profile display columns are incomplete: {sorted(required_columns - set(columns))}")


def main(root):
    root = Path(root)
    profile_document = load_yaml(root / "meta" / "compliance-profile.yml")
    profiles = profile_document.get("profiles")
    if not isinstance(profiles, list) or len(profiles) != 3:
        raise AssertionError("meta/compliance-profile.yml must define exactly three profiles")

    profile_ids = {profile.get("id") for profile in profiles}
    if profile_ids != EXPECTED_PROFILE_IDS:
        raise AssertionError(f"Unexpected profile IDs: {profile_ids}")
    if len(profile_ids) != len(profiles):
        raise AssertionError("Profile IDs must be unique")

    for profile in profiles:
        validate_profile(profile)

    stig = next(profile for profile in profiles if profile["id"] == "windows-server-stig")
    if stig["framework"] != "DISA_STIG" or stig["scanner"] != "scc":
        raise AssertionError("STIG profile identity is incorrect")
    if stig["certification"]["status"] != "certified":
        raise AssertionError("STIG certification status must be certified")

    for profile_id in ("windows-server-cis-l1", "windows-server-cis-l2"):
        profile = next(profile for profile in profiles if profile["id"] == profile_id)
        if profile["framework"] != "CIS_BENCHMARK" or profile["scanner"] != "windows_manage_cis":
            raise AssertionError(f"CIS profile identity is incorrect for {profile_id}")
        if profile["certification"]["status"] != "uncertified":
            raise AssertionError(f"CIS certification status must be uncertified for {profile_id}")
        if profile["display"]["gauge_unit"] != "recommendations":
            raise AssertionError(f"CIS display gauge unit is incorrect for {profile_id}")

    pattern_expectations = {
        "compliance_stig": {"name": "compliance-windows-stig", "frameworks": {"DISA STIG V3R9", "DISA STIG V2R11", "DISA STIG V1R4"}},
        "compliance_cis_l1": {"name": "compliance-windows-cis-l1", "frameworks": {"CIS Benchmark Level 1 v5.0.1", "CIS Benchmark Level 1 v5.1.0", "CIS Benchmark Level 1 v2.1.1"}},
        "compliance_cis_l2": {"name": "compliance-windows-cis-l2", "frameworks": {"CIS Benchmark Level 2 v5.0.1", "CIS Benchmark Level 2 v5.1.0", "CIS Benchmark Level 2 v2.1.1"}},
    }
    for directory, expected in pattern_expectations.items():
        pattern = load_yaml(root / "extensions" / "patterns" / directory / "metadata.yml")
        if pattern.get("source") != "infra.windows_ops":
            raise AssertionError(f"Pattern metadata source is incorrect for {directory}")
        if pattern.get("domain") != "security":
            raise AssertionError(f"Pattern metadata domain is incorrect for {directory}")
        if pattern.get("name") != expected["name"]:
            raise AssertionError(f"Pattern metadata name is incorrect for {directory}")
        if pattern.get("platform", {}).get("os_family") != ["Windows"]:
            raise AssertionError(f"Pattern platform os_family is incorrect for {directory}")
        if set(pattern.get("platform", {}).get("os_version", [])) != EXPECTED_WINDOWS_VERSIONS:
            raise AssertionError(f"Pattern platform os_version is incorrect for {directory}")
        if not expected["frameworks"].issubset(set(pattern.get("frameworks", []))):
            raise AssertionError(f"Pattern frameworks are incomplete for {directory}")



if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate_metadata.py COLLECTION_ROOT")
    main(sys.argv[1])
