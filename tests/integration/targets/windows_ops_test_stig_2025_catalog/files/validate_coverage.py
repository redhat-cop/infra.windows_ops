"""Check shipped 2025 implementations and findings without local docs."""

import json
from pathlib import Path
import sys

from ansible.plugins.filter.core import FilterModule
from jinja2 import Environment, StrictUndefined
import yaml


def category_loops(tasks):
    for task in tasks:
        expression = task.get("loop")
        if isinstance(expression, str) and expression.strip().startswith("{{"):
            yield expression
        for section in ["block", "always", "rescue"]:
            yield from category_loops(task.get(section, []))


root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
source = yaml.safe_load((role / "vars/stig_2025_v1r4.yml").read_text())
rules = source["windows_manage_stig_2025_catalog"]
metadata = source["windows_manage_stig_benchmark_metadata"]
assert len(rules) == len({r["stig_id"] for r in rules}) == 291
assert not any(r["kind"] == "manual" for r in rules)
readme = (role / "README.md").read_text()
heading = "Windows Server 2025 operating inputs and manual responsibilities"
assert heading in readme
assert "Human/physical remainder" in readme
rule_tasks = yaml.safe_load((role / "tasks/2025/rule.yml").read_text())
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
    implementation = role / f"tasks/2025/{category}.yml"
    tasks = yaml.safe_load(implementation.read_text())
    matching = [
        task for task in tasks
        if task.get("when") == (
            f"windows_manage_stig_2025_control.kind == '{control['kind']}'"
        )
    ]
    assert len(matching) == 1 and matching[0]["block"], vid
    assert control["check"].strip() and control["fix"].strip(), vid
    # Exercise the actual finding expression with an unresolved assessment.
    # No host compliance or domain execution is inferred from this fixture.
    findings = render_finding(**{
        "windows_manage_stig_results": [],
        "windows_manage_stig_2025_control": control,
        "windows_manage_stig_2025_result": {
            "status": "MANUAL", "changed": False, "scored": False,
            "manual_remediation": True,
            "remediation_notes": "Independent verification remains pending",
        },
        "windows_manage_stig_benchmark_metadata": metadata,
        "windows_manage_stig_2025_manual_evidence": {},
        "windows_manage_stig_is_domain_controller": False,
        "windows_manage_stig_2025_domain_joined": False,
        "windows_manage_stig_2025_is_core": False,
        "windows_manage_stig_classification": "UNCLASSIFIED",
        "windows_manage_stig_2025_sharepoint_evidence": "",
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
        control["kind"] not in ["manual", "type1_2025", "support_2025"]
    ), vid
print(json.dumps({
    "official_rules_accounted_for": len(rules),
    "manual_procedures": len(rules),
    "qualification_is_separate": True,
}))

# Exercise the actual source applicability expression across every OS-role,
# installation and classification combination, independently of handler stubs.
applicability = rule_tasks[0]["ansible.builtin.set_fact"][
    "windows_manage_stig_2025_applicable"
]
evaluate_applicability = env.compile_expression(applicability.strip()[2:-2])
contexts = 0
for rule in rules:
    for domain_role in [2, 3, 4, 5]:
        for core in [False, True]:
            for classification in ["UNCLASSIFIED", "SECRET"]:
                dc = domain_role in [4, 5]
                joined = domain_role in [3, 4, 5]
                observed = evaluate_applicability(**{
                    "windows_manage_stig_2025_control": rule,
                    "windows_manage_stig_is_domain_controller": dc,
                    "windows_manage_stig_2025_domain_joined": joined,
                    "windows_manage_stig_2025_is_core": core,
                    "windows_manage_stig_classification": classification,
                    "windows_manage_stig_2025_sharepoint_host": False,
                })
                expected = (
                    (rule["applies_to"] != "dc" or dc)
                    and (rule["applies_to"] != "member" or not dc)
                    and (not rule["domain_only"] or joined)
                    and (not rule["exclude_core"] or not core)
                    and (
                        not rule["unclassified_only"]
                        or classification == "UNCLASSIFIED"
                    )
                )
                assert observed == expected, (
                    rule["stig_id"], domain_role, core, classification
                )
                contexts += 1
execution = next(task for task in rule_tasks if task.get("block"))
assert (
    "windows_manage_stig_2025_control.applies_to != 'dc'"
    not in execution["when"]
)
assert all(rule["stig_id"] in readme for rule in rules)
print(json.dumps({
    "source_applicability_cases": contexts, "dc_execution_blocked": False
}))

# Ansible templates loop filters before inherited block guards. Unrelated
# category handlers must not evaluate undefined or stale native result facts.


loop_guards = 0
for category in sorted({rule["category"] for rule in rules}):
    name = "user_rights_assignment" if category == "user_rights" else category
    tasks = yaml.safe_load((role / f"tasks/2025/{name}.yml").read_text())
    for expression in category_loops(tasks):
        actual = env.compile_expression(expression.strip()[2:-2])(
            windows_manage_stig_2025_control={"kind": "unrelated"}
        )
        assert actual == [], (category, expression)
        loop_guards += 1
assert loop_guards >= 18
print(json.dumps({"unrelated_category_loop_guards": loop_guards}))
