"""Validate AAP setup data for Windows compliance patterns."""

import sys
from pathlib import Path

import yaml


EXPECTED = {
    "compliance_stig": {
        "template": "Windows Compliance / STIG Assessment",
        "playbook": "playbooks/run_scc.yml",
        "environment": "apd-ee-25-windows-stig",
        "profile_name": "Windows Server STIG",
        "framework": "DISA_STIG",
        "scanner": "scc",
        "cis_level": None,
    },
    "compliance_cis_l1": {
        "template": "Windows Compliance / CIS Level 1 Assessment",
        "playbook": "playbooks/run_cis.yml",
        "environment": "apd-ee-25-windows-cis-l1",
        "profile_name": (
            "Windows Server CIS Level 1 Member Server"
        ),
        "framework": "CIS_BENCHMARK",
        "scanner": "windows_manage_cis",
        "cis_level": 1,
    },
    "compliance_cis_l2": {
        "template": "Windows Compliance / CIS Level 2 Assessment",
        "playbook": "playbooks/run_cis.yml",
        "environment": "apd-ee-25-windows-cis-l2",
        "profile_name": (
            "Windows Server CIS Level 2 Member Server"
        ),
        "framework": "CIS_BENCHMARK",
        "scanner": "windows_manage_cis",
        "cis_level": 2,
    },
}

PROJECT = "Windows Compliance / Project"
REPOSITORY = "https://github.com/redhat-cop/infra.windows_ops.git"
TARGET_HOSTS = "all:!localhost:!127.0.0.1"
VERSIONS = {"2019", "2022", "2025"}


def load_yaml(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def validate_pattern(root, directory, expected):
    pattern = root / "extensions" / "patterns" / directory
    setup = load_yaml(pattern / "setup.yml")

    templates = setup.get("controller_templates", [])
    require(
        len(templates) == 1,
        f"{directory} must define one assessment template",
    )

    template = templates[0]
    require(
        template.get("name") == expected["template"],
        f"{directory} template name is incorrect",
    )
    require(
        template.get("playbook") == expected["playbook"],
        f"{directory} playbook is incorrect",
    )
    require(
        template.get("execution_environment")
        == expected["environment"],
        f"{directory} execution environment is incorrect",
    )
    require(
        template.get("ask_inventory_on_launch", False),
        f"{directory} must prompt for inventory",
    )
    require(
        template.get("use_fact_cache", False),
        f"{directory} must enable fact storage",
    )

    extra = template.get("extra_vars", {})
    require(
        extra.get("profile_name") == expected["profile_name"],
        f"{directory} profile_name is incorrect",
    )
    require(
        extra.get("framework") == expected["framework"],
        f"{directory} framework is incorrect",
    )
    require(
        extra.get("scanner") == expected["scanner"],
        f"{directory} scanner is incorrect",
    )
    require(
        extra.get("compliance_target_hosts") == TARGET_HOSTS,
        f"{directory} target-host default is incorrect",
    )

    platform = extra.get("platform_spec", {})
    require(
        platform.get("os_family") == ["Windows"],
        f"{directory} platform os_family is incorrect",
    )
    require(
        set(platform.get("os_version", [])) == VERSIONS,
        f"{directory} platform os_version is incorrect",
    )

    if expected["cis_level"] is None:
        require(
            "cis_level" not in extra
            and "windows_manage_cis_profile" not in extra,
            "STIG template must not define CIS variables",
        )
    else:
        require(
            extra.get("cis_level") == expected["cis_level"],
            f"{directory} cis_level is incorrect",
        )
        profile = f"Level {expected['cis_level']}"
        require(
            extra.get("windows_manage_cis_profile") == profile,
            f"{directory} CIS profile is incorrect",
        )
        require(
            extra.get("windows_manage_cis_audit_only") is True,
            f"{directory} must default to audit-only execution",
        )

    environments = setup.get("controller_execution_environments", [])
    require(
        len(environments) == 1
        and environments[0].get("name") == expected["environment"],
        f"{directory} environment definition is incorrect",
    )

    projects = setup.get("controller_projects", [])
    require(
        len(projects) == 1 and projects[0].get("name") == PROJECT,
        f"{directory} project definition is incorrect",
    )
    require(
        projects[0].get("scm_url") == REPOSITORY,
        f"{directory} project SCM URL is incorrect",
    )


def main(root):
    root = Path(root)
    for directory, expected in EXPECTED.items():
        validate_pattern(root, directory, expected)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate_patterns.py COLLECTION_ROOT")
    main(sys.argv[1])
