"""Check the shipped 2019 catalog without development-process docs."""

import json
from pathlib import Path
import sys

from ansible.plugins.filter.core import FilterModule
from jinja2 import Environment, StrictUndefined
import yaml

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
source = yaml.safe_load((role / "vars/stig_2019_v3r9.yml").read_text())
rules = source["windows_manage_stig_2019_catalog"]
metadata = source["windows_manage_stig_benchmark_metadata"]
assert len(rules) == len({r["stig_id"] for r in rules}) == 282
assert not (role / "vars/stig_2019_v3r7.yml").exists()

rule_tasks = yaml.safe_load((role / "tasks/2019/rule.yml").read_text())
expression = next(
    task["ansible.builtin.set_fact"]["windows_manage_stig_results"]
    for task in rule_tasks
    if "windows_manage_stig_results"
    in task.get("ansible.builtin.set_fact", {})
)
env = Environment(undefined=StrictUndefined)
env.filters.update(FilterModule().filters())
render_finding = env.compile_expression(expression.strip()[2:-2])

category_files = {
    "account_policies": "account_policies",
    "audit_policies": "audit_policies",
    "user_rights": "user_rights_assignment",
    "security_options": "security_options",
    "registry_settings": "registry_settings",
    "system_services": "system_services",
    "manual_controls": "manual_controls",
}
assert {r["category"] for r in rules} == set(category_files)
for category, filename in category_files.items():
    tasks = yaml.safe_load(
        (role / f"tasks/2019/{filename}.yml").read_text()
    )
    assert any(
        task.get("ansible.builtin.include_tasks") == "2019/rule.yml"
        and f'"equalto", "{category}"' in task.get("loop", "")
        for task in tasks
    ), category

for control in rules:
    vid = control["stig_id"]
    assert control["check"].strip() and control["fix"].strip(), vid
    findings = render_finding(**{
        "windows_manage_stig_results": [],
        "windows_manage_stig_2019_control": control,
        "windows_manage_stig_2019_result": {
            "status": "MANUAL", "changed": False, "scored": False,
            "manual_remediation": True,
            "severity_override": None,
            "remediation_notes": "Independent verification remains pending",
        },
        "windows_manage_stig_benchmark_metadata": metadata,
        "windows_manage_stig_2019_manual_evidence": {},
        "windows_manage_stig_is_domain_controller": False,
        "windows_manage_stig_2019_domain_joined": False,
        "windows_manage_stig_2019_is_core": False,
        "windows_manage_stig_classification": "UNCLASSIFIED",
        "windows_manage_stig_2019_sharepoint_evidence": "",
        "ansible_check_mode": True,
    })
    assert len(findings) == 1, vid
    finding = findings[0]
    assert finding["stig_id"] == vid
    assert finding["rule_id"] == control["rule_id"]
    assert finding["rule_version"] == control["rule_version"]
    assert finding["source_sha256"] == metadata["source_sha256"]
    assert finding["check_content"] == control["check"]
    assert finding["fix_text"] == control["fix"]
    assert finding["status"] == "MANUAL" and not finding["changed"], vid
    assert finding["severity"] == control["severity"], vid
    assert "docs/" not in finding["manual_procedure"], vid
    assert "check_content" in finding["manual_procedure"], vid
    assert "fix_text" in finding["manual_procedure"], vid
    assert "roles/windows_manage_stig/README.md" in (
        finding["manual_procedure"]
    ), vid
    assert finding["automated_remediation_available"] == (
        control["kind"] not in ["manual", "type1_2019"]
    ), vid

print(json.dumps({
    "official_rules_accounted_for": len(rules),
    "manual_procedures": len(rules),
    "qualification_is_separate": True,
}))
