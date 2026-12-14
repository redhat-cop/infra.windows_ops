"""Check shipped 2022 implementations and findings without local docs."""

import json
from pathlib import Path
import sys

from ansible.plugins.filter.core import FilterModule
from jinja2 import Environment, StrictUndefined
import yaml

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
source = yaml.safe_load((role / "vars/stig_2022_v2r11.yml").read_text())
rules = source["windows_manage_stig_2022_catalog"]
metadata = source["windows_manage_stig_benchmark_metadata"]
assert len(rules) == len({r["stig_id"] for r in rules}) == 277
assert not (role / "vars/stig_2022_v2r7.yml").exists()
readme = (role / "README.md").read_text()
heading = "Windows Server 2022 operating inputs and manual responsibilities"
assert heading in readme
assert "Human/physical remainder" in readme
rule_tasks = yaml.safe_load((role / "tasks/2022/rule.yml").read_text())
expression = next(
    task["ansible.builtin.set_fact"]["windows_manage_stig_results"]
    for task in rule_tasks
    if "windows_manage_stig_results"
    in task.get("ansible.builtin.set_fact", {})
)
env = Environment(undefined=StrictUndefined)
env.filters.update(FilterModule().filters())
render_finding = env.compile_expression(expression.strip()[2:-2])
for control in rules:
    vid = control["stig_id"]
    category = (
        "user_rights_assignment" if control["category"] == "user_rights"
        else control["category"]
    )
    implementation = role / f"tasks/2022/{category}.yml"
    tasks = yaml.safe_load(implementation.read_text())
    matching = [
        task for task in tasks
        if task.get("when") == (
            f"windows_manage_stig_2022_control.kind == '{control['kind']}'"
        )
    ]
    assert len(matching) == 1 and matching[0]["block"], vid
    assert control["check"].strip() and control["fix"].strip(), vid
    # Exercise the actual finding expression with an unresolved assessment.
    # No host compliance or domain execution is inferred from this fixture.
    findings = render_finding(**{
        "windows_manage_stig_results": [],
        "windows_manage_stig_2022_control": control,
        "windows_manage_stig_2022_result": {
            "status": "MANUAL", "changed": False, "scored": False,
            "manual_remediation": True,
            "remediation_notes": "Independent verification remains pending",
        },
        "windows_manage_stig_benchmark_metadata": metadata,
        "windows_manage_stig_2022_manual_evidence": {},
        "windows_manage_stig_is_domain_controller": False,
        "windows_manage_stig_2022_domain_joined": False,
        "windows_manage_stig_2022_is_core": False,
        "windows_manage_stig_classification": "UNCLASSIFIED",
        "windows_manage_stig_2022_sharepoint_evidence": "",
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
    assert "docs/" not in finding["manual_procedure"], vid
    assert "check_content" in finding["manual_procedure"], vid
    assert "fix_text" in finding["manual_procedure"], vid
    assert "roles/windows_manage_stig/README.md" in (
        finding["manual_procedure"]
    ), vid
    assert finding["automated_remediation_available"] == (
        control["kind"] not in ["manual", "type1_2022"]
    ), vid
print(json.dumps({
    "official_rules_accounted_for": len(rules),
    "manual_procedures": len(rules),
    "qualification_is_separate": True,
}))
