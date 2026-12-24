"""Validate AAP setup data for Windows compliance patterns."""

import sys
from pathlib import Path

import yaml


EXPECTED = {
    "compliance_stig": {
        "template": "Windows Compliance / STIG Assessment",
        "playbook": "playbooks/run_scc.yml",
        "environment": "apd-ee-25-windows-stig",
        "image": "quay.io/redhat-cop/apd-ee-25-windows-stig:latest",
        "labels": [
            "infra.windows_ops",
            "compliance_pattern",
            "compliance_stig_assessment",
        ],
        "profile_name": "Windows Server STIG",
        "framework": "DISA_STIG",
        "scanner": "scc",
        "cis_level": None,
        "certification_status": "certified",
        "certification_authority": "NIST SCAP 1.2",
        "ask_variables": False,
    },
    "compliance_cis_l1": {
        "template": "Windows Compliance / CIS Level 1 Assessment",
        "playbook": "playbooks/run_cis.yml",
        "environment": "apd-ee-25-windows-cis-l1",
        "image": "quay.io/redhat-cop/apd-ee-25-windows-cis-l1:latest",
        "labels": [
            "infra.windows_ops",
            "compliance_pattern",
            "compliance_cis_l1_assessment",
        ],
        "profile_name": "Windows Server CIS Level 1 Member Server",
        "framework": "CIS_BENCHMARK",
        "scanner": "windows_manage_cis",
        "cis_level": 1,
        "certification_status": "uncertified",
        "certification_authority": "",
        "ask_variables": True,
    },
    "compliance_cis_l2": {
        "template": "Windows Compliance / CIS Level 2 Assessment",
        "playbook": "playbooks/run_cis.yml",
        "environment": "apd-ee-25-windows-cis-l2",
        "image": "quay.io/redhat-cop/apd-ee-25-windows-cis-l2:latest",
        "labels": [
            "infra.windows_ops",
            "compliance_pattern",
            "compliance_cis_l2_assessment",
        ],
        "profile_name": "Windows Server CIS Level 2 Member Server",
        "framework": "CIS_BENCHMARK",
        "scanner": "windows_manage_cis",
        "cis_level": 2,
        "certification_status": "uncertified",
        "certification_authority": "",
        "ask_variables": True,
    },
}

PROJECT = "Windows Compliance / Project"
REPOSITORY = "https://github.com/redhat-cop/infra.windows_ops.git"
TARGET_HOSTS = "all:!localhost:!127.0.0.1"
ORGANIZATION = "{{ organization | default('Default') }}"
CREDENTIAL = "{{ credential | default(omit, true) }}"
VERSIONS = ["2019", "2022", "2025"]


def load_yaml(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def require_one(items, message):
    require(isinstance(items, list) and len(items) == 1, message)
    return items[0]


def validate_labels(setup, expected, directory):
    labels = setup.get("controller_labels", [])
    require(isinstance(labels, list), f"{directory} labels must be a list")

    actual = [label.get("name") for label in labels]
    require(
        actual == expected["labels"],
        f"{directory} label definitions are incorrect",
    )
    require(
        all(label.get("organization") == ORGANIZATION for label in labels),
        f"{directory} label organizations are incorrect",
    )


def validate_environment(setup, expected, directory):
    environment = require_one(
        setup.get("controller_execution_environments", []),
        f"{directory} must define one execution environment",
    )
    require(
        environment.get("name") == expected["environment"],
        f"{directory} execution environment name is incorrect",
    )
    require(
        environment.get("image") == expected["image"],
        f"{directory} execution environment image is incorrect",
    )
    require(
        environment.get("pull") == "always",
        f"{directory} execution environment pull policy is incorrect",
    )


def validate_project(setup, directory):
    project = require_one(
        setup.get("controller_projects", []),
        f"{directory} must define one project",
    )
    require(
        project.get("name") == PROJECT,
        f"{directory} project name is incorrect",
    )
    require(
        project.get("organization") == ORGANIZATION,
        f"{directory} project organization is incorrect",
    )
    require(
        project.get("scm_branch") == "main",
        f"{directory} project branch is incorrect",
    )
    require(
        project.get("scm_clean") == "no"
        and project.get("scm_delete_on_update") == "no",
        f"{directory} project cleanup policy is incorrect",
    )
    require(
        project.get("scm_type") == "git"
        and project.get("scm_update_on_launch") == "yes",
        f"{directory} project SCM policy is incorrect",
    )
    require(
        project.get("scm_url") == REPOSITORY,
        f"{directory} project SCM URL is incorrect",
    )
    require(
        project.get("credential") == CREDENTIAL,
        f"{directory} project credential default is incorrect",
    )


def validate_template(setup, expected, directory):
    template = require_one(
        setup.get("controller_templates", []),
        f"{directory} must define one assessment template",
    )
    require(
        template.get("name") == expected["template"],
        f"{directory} template name is incorrect",
    )
    require(
        template.get("playbook") == expected["playbook"],
        f"{directory} playbook is incorrect",
    )
    require(
        template.get("execution_environment") == expected["environment"],
        f"{directory} execution environment is incorrect",
    )
    require(
        template.get("ask_inventory_on_launch", False),
        f"{directory} must prompt for inventory",
    )
    require(
        template.get("ask_credential_on_launch", False),
        f"{directory} must prompt for credentials",
    )
    require(
        template.get("ask_limit_on_launch", True) is False,
        f"{directory} must disable limit prompting",
    )
    require(
        template.get("ask_variables_on_launch", False)
        is expected["ask_variables"],
        f"{directory} variable prompting is incorrect",
    )
    require(
        template.get("use_fact_cache", False),
        f"{directory} must enable fact storage",
    )
    require(
        template.get("labels") == expected["labels"],
        f"{directory} template labels are incorrect",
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
        extra.get("certification_status")
        == expected["certification_status"],
        f"{directory} certification status is incorrect",
    )
    require(
        extra.get("certification_authority")
        == expected["certification_authority"],
        f"{directory} certification authority is incorrect",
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
        platform.get("os_version") == VERSIONS,
        f"{directory} platform os_version is incorrect",
    )

    if expected["cis_level"] is None:
        require(
            "cis_level" not in extra
            and "windows_manage_cis_profile" not in extra,
            "STIG template must not define CIS variables",
        )
        require(
            extra.get("scc_certification_status") == "certified"
            and extra.get("scc_certification_authority")
            == "NIST SCAP 1.2",
            "STIG report certification variables are incorrect",
        )
    else:
        description = template.get("description", "")
        require(
            "cis_rules_metadata_files" in description
            and "cis_evidence_dir" in description
            and "backstage_api_url" in description,
            f"{directory} must document its mandatory launch inputs",
        )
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


def validate_pattern(root, directory, expected):
    pattern = root / "extensions" / "patterns" / directory
    setup = load_yaml(pattern / "setup.yml")

    validate_labels(setup, expected, directory)
    validate_environment(setup, expected, directory)
    validate_project(setup, directory)
    validate_template(setup, expected, directory)


def main(root):
    root = Path(root)
    for directory, expected in EXPECTED.items():
        validate_pattern(root, directory, expected)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate_patterns.py COLLECTION_ROOT")
    main(sys.argv[1])
