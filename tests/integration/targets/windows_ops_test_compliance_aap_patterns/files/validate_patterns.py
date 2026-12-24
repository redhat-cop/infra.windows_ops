"""Validate AAP pattern setup data for the three Windows compliance profiles."""

import sys
from pathlib import Path

import yaml


EXPECTED = {
    "compliance_stig": {
        "template": "Windows Compliance / STIG Assessment",
        "playbook": "playbooks/run_scc.yml",
        "execution_environment": "apd-ee-25-windows-stig",
        "profile_name": "Windows Server STIG",
        "framework": "DISA_STIG",
        "scanner": "scc",
        "cis_level": None,
    },
    "compliance_cis_l1": {
        "template": "Windows Compliance / CIS Level 1 Assessment",
        "playbook": "playbooks/run_cis.yml",
        "execution_environment": "apd-ee-25-windows-cis-l1",
        "profile_name": "Windows Server CIS Level 1 Member Server",
        "framework": "CIS_BENCHMARK",
        "scanner": "windows_manage_cis",
        "cis_level": 1,
    },
    "compliance_cis_l2": {
        "template": "Windows Compliance / CIS Level 2 Assessment",
        "playbook": "playbooks/run_cis.yml",
        "execution_environment": "apd-ee-25-windows-cis-l2",
        "profile_name": "Windows Server CIS Level 2 Member Server",
        "framework": "CIS_BENCHMARK",
        "scanner": "windows_manage_cis",
        "cis_level": 2,
    },
}


def load_yaml(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def validate_pattern(root, directory, expected):
    setup = load_yaml(root / "extensions" / "patterns" / directory / "setup.yml")
    templates = setup.get("controller_templates", [])
    if len(templates) != 1:
        raise AssertionError(f"{directory} must define exactly one assessment template")

    template = templates[0]
    if template.get("name") != expected["template"]:
        raise AssertionError(f"{directory} template name is incorrect")
    if template.get("playbook") != expected["playbook"]:
        raise AssertionError(f"{directory} playbook is incorrect")
    if template.get("execution_environment") != expected["execution_environment"]:
        raise AssertionError(f"{directory} execution environment is incorrect")
    if not template.get("ask_inventory_on_launch", False):
        raise AssertionError(f"{directory} must prompt for inventory")
    if not template.get("use_fact_cache", False):
        raise AssertionError(f"{directory} must enable fact storage")

    extra_vars = template.get("extra_vars", {})
    if extra_vars.get("profile_name") != expected["profile_name"]:
        raise AssertionError(f"{directory} profile_name is incorrect")
    if extra_vars.get("framework") != expected["framework"]:
        raise AssertionError(f"{directory} framework is incorrect")
    if extra_vars.get("scanner") != expected["scanner"]:
        raise AssertionError(f"{directory} scanner is incorrect")
    if extra_vars.get("compliance_target_hosts") != "all:!localhost:!127.0.0.1":
        raise AssertionError(f"{directory} compliance_target_hosts default is incorrect")

    platform = extra_vars.get("platform_spec", {})
    if platform.get("os_family") != ["Windows"]:
        raise AssertionError(f"{directory} platform os_family is incorrect")
    if set(platform.get("os_version", [])) != {"2019", "2022", "2025"}:
        raise AssertionError(f"{directory} platform os_version is incorrect")

    if expected["cis_level"] is None:
        if "cis_level" in extra_vars or "windows_manage_cis_profile" in extra_vars:
            raise AssertionError("STIG template must not define CIS variables")
    else:
        if extra_vars.get("cis_level") != expected["cis_level"]:
            raise AssertionError(f"{directory} cis_level is incorrect")
        expected_profile = f"Level {expected['cis_level']}"
        if extra_vars.get("windows_manage_cis_profile") != expected_profile:
            raise AssertionError(f"{directory} CIS profile is incorrect")
        if extra_vars.get("windows_manage_cis_audit_only") is not True:
            raise AssertionError(f"{directory} must default to audit-only execution")

    environments = setup.get("controller_execution_environments", [])
    if len(environments) != 1 or environments[0].get("name") != expected["execution_environment"]:
        raise AssertionError(f"{directory} execution environment definition is incorrect")

    projects = setup.get("controller_projects", [])
    if len(projects) != 1 or projects[0].get("name") != "Windows Compliance / Project":
        raise AssertionError(f"{directory} project definition is incorrect")
    if projects[0].get("scm_url") != "https://github.com/redhat-cop/infra.windows_ops.git":
        raise AssertionError(f"{directory} project SCM URL is incorrect")


def main(root):
    root = Path(root)
    for directory, expected in EXPECTED.items():
        validate_pattern(root, directory, expected)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate_patterns.py COLLECTION_ROOT")
    main(sys.argv[1])
