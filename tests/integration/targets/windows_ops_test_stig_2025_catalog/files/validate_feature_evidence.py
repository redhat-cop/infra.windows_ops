"""Reject incomplete feature evidence using the actual production guards."""

from copy import deepcopy

from ansible.plugins.filter.core import FilterModule
from ansible.plugins.test.core import TestModule
from jinja2 import Environment, StrictUndefined, TemplateError
import yaml


def validate_feature_evidence(role, rules):
    env = Environment(undefined=StrictUndefined)
    env.filters.update(FilterModule().filters())
    env.tests.update(TestModule().tests())
    feature_path = role / "tasks/2025/checks/feature.yml"
    tasks = yaml.safe_load(feature_path.read_text())
    block = tasks[-1]["block"]
    guards = [task["ansible.builtin.assert"]["that"] for task in block
              if "ansible.builtin.assert" in task]
    assert len(guards) == 2
    report = block[-1]["ansible.builtin.set_fact"][
        "windows_manage_stig_2025_result"
    ]
    query_tasks = [task for task in block
                   if "ansible.windows.win_feature_info" in task]
    assert len(query_tasks) == 2
    for task in query_tasks:
        assert not task.get("ignore_errors", False)
        assert "failed_when" not in task

    count = 0
    for rule in rules:
        if rule["kind"] != "feature":
            continue
        # Independent whitelist: no other missing feature can become PASS.
        absent_allowed = rule["stig_id"] in ["V-278019", "V-278026"]
        feature = {"name": rule["feature"], "installed": False,
                   "install_state": "Available"}
        available = {"exists": True, "features": [feature]}
        removed = deepcopy(available)
        removed["features"][0]["install_state"] = "Removed"
        installed = deepcopy(available)
        installed["features"][0].update(
            installed=True, install_state="Installed"
        )
        wrong_name = deepcopy(available)
        wrong_name["features"][0]["name"] = "UnrelatedFeature"
        non_boolean = deepcopy(available)
        non_boolean["features"][0]["installed"] = "false"
        unknown_state = deepcopy(available)
        unknown_state["features"][0]["install_state"] = "Unknown"
        cases = [
            (available, True, "PASS"),
            (removed, True, "PASS"),
            (installed, True, "FAIL"),
            ({"exists": False, "features": []}, absent_allowed, "PASS"),
            ({}, False, None),
            ({"exists": "false", "features": []}, False, None),
            ({"exists": True, "features": []}, False, None),
            ({"exists": True, "features": [feature, feature]}, False, None),
            ({"exists": False, "features": [feature]}, False, None),
            (wrong_name, False, None),
            (non_boolean, False, None),
            (unknown_state, False, None),
        ]
        for evidence, expected, status in cases:
            context = {
                "windows_manage_stig_2025_control": rule,
                "windows_manage_stig_2025_feature_before": evidence,
                "windows_manage_stig_2025_feature_after": evidence,
                "windows_manage_stig_2025_feature_apply": {"changed": False},
            }
            for conditions in guards:
                try:
                    accepted = all(
                        env.compile_expression(c)(**context)
                        for c in conditions
                    )
                except (TemplateError, KeyError, TypeError, IndexError):
                    accepted = False
                assert bool(accepted) == expected, (rule["stig_id"], evidence)
                count += 1
            if expected:
                actual = env.from_string(report["status"]).render(context)
                assert actual == status, (rule["stig_id"], evidence, actual)
                changed = report["changed"].strip()[2:-2]
                assert not env.compile_expression(changed)(**context)
                notes = env.from_string(
                    report["remediation_notes"]
                ).render(context)
                if not evidence["exists"]:
                    assert notes == rule["missing_feature_reason"]
    print(f"Validated {count} source-bound feature evidence guards")
