"""Check role dispatch and reports across supported OS versions."""

from itertools import combinations
from pathlib import Path
import sys

from ansible.plugins.filter.core import FilterModule
from jinja2 import Environment, StrictUndefined
import yaml

repo = Path(sys.argv[1]).resolve()
role = repo / "roles/windows_manage_stig"
env = Environment(undefined=StrictUndefined)
env.filters.update(FilterModule().filters())
main = yaml.safe_load((role / "tasks/main.yml").read_text())
defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
report = yaml.safe_load((role / "tasks/generate_report.yml").read_text())
report_data = next(
    task["ansible.builtin.set_fact"]["windows_manage_stig_report_data"]
    for task in report
    if "windows_manage_stig_report_data"
    in task.get("ansible.builtin.set_fact", {})
)
html = (role / "templates/stig_report.html.j2").read_text().splitlines()
html_mode = next(line for line in html if "<strong>Mode:</strong>" in line)
html_secure_boot = next(
    line for line in html if "<td>Secure Boot</td>" in line
)
categories = [
    "account_policies",
    "audit_policies",
    "user_rights",
    "security_options",
    "registry_settings",
    "system_services",
    "manual_controls",
]
category_files = {name: name for name in categories}
category_files["user_rights"] = "user_rights_assignment"
route_cases = 0
for version in ["2019", "2022", "2025"]:
    version_name = defaults["windows_manage_stig_benchmark_versions"][version]
    source = yaml.safe_load((
        role / "vars" / f"stig_{version}_{version_name.lower()}.yml"
    ).read_text())
    canonical = f"windows_manage_stig_{version}_catalog" in source
    version_defaults = source.get("windows_manage_stig_version_defaults", {})
    # Omit other OS switches to expose accidental coupling.
    context = {
        "windows_manage_stig_detected_version": version,
        "windows_manage_stig_generate_report": True,
        "windows_manage_stig_benchmark_metadata": {"os_version": version},
        "windows_manage_stig_version_defaults": version_defaults,
        "ansible_check_mode": False,
        "inventory_hostname": "scope-fixture",
    }
    for size in range(len(categories) + 1):
        for selected in combinations(categories, size):
            context["windows_manage_stig_categories"] = selected
            context[f"windows_manage_stig_{version}_selected_rules"] = [
                {"category": c} for c in selected
            ]
            paths = []
            for task in main:
                include = task.get("ansible.builtin.include_tasks")
                if not isinstance(include, str):
                    continue
                conditions = task.get("when", [])
                if isinstance(conditions, str):
                    conditions = [conditions]
                if all(
                    env.compile_expression(c)(**context) for c in conditions
                ):
                    path = env.from_string(include).render(context)
                    if path == f"{version}/main.yml":
                        entry_tags = task.get("tags", [])
                        dispatch = yaml.safe_load(
                            (role / "tasks" / path).read_text()
                        )
                        rule_tasks = yaml.safe_load((
                            role / "tasks" / version / "rule.yml"
                        ).read_text())
                        implementation = next(
                            child["ansible.builtin.include_tasks"]
                            for task in rule_tasks
                            for child in task.get("block", [])
                            if "ansible.builtin.include_tasks" in child
                        )
                        if isinstance(implementation, dict):
                            implementation = implementation["file"]
                        assert len(dispatch) == len(categories)
                        for task in dispatch:
                            assert task["ansible.builtin.include_tasks"] == (
                                f"{version}/rule.yml"
                            )
                            rules = env.compile_expression(
                                task["loop"].strip()[2:-2]
                            )(**context)
                            for control in rules:
                                assert control["category"] in task["tags"]
                                assert control["category"] in entry_tags
                                values = dict(context)
                                values[task["loop_control"]["loop_var"]] = (
                                    control
                                )
                                paths.append(env.from_string(
                                    implementation
                                ).render(values))
                    elif path == f"{version}/initialize.yml":
                        paths.append(path)
                        initialization = yaml.safe_load(
                            (role / "tasks" / path).read_text()
                        )
                        for prerequisite in initialization:
                            condition = prerequisite.get("when", "true")
                            if env.compile_expression(condition)(**context):
                                key = "ansible.builtin.include_tasks"
                                paths.append(prerequisite[key])
                    else:
                        paths.append(path)
            order = list(categories)
            if canonical:
                order.remove("security_options")
                order.insert(1, "security_options")
            expected = ["validate_system.yml"]
            if canonical:
                if version == "2019":
                    expected.append(f"{version}/initialize.yml")
                expected.append(f"{version}/prepare.yml")
            expected.extend(
                f"{version}/{category_files[c]}.yml"
                for c in order
                if c in selected
                or (not canonical and c == "manual_controls")
            )
            expected.append(
                f"{version}/metrics.yml" if canonical
                else f"{version}/advanced_features.yml"
            )
            expected.append("generate_report.yml")
            assert paths == expected, (version, selected, paths, expected)
            route_cases += 1
    age = env.from_string(defaults["windows_manage_stig_maximum_password_age"])
    assert int(age.render(context)) == int(
        version_defaults.get("maximum_password_age", 60) if canonical else 60
    )
    if canonical:
        context[f"windows_manage_stig_{version}_coverage"] = {
            "source": version
        }
    expected_coverage = {"source": version} if canonical else {}
    coverage = report_data["coverage"].strip()[2:-2].strip()
    assert env.compile_expression(coverage)(**context) == expected_coverage
    for check_mode in [False, True]:
        context["ansible_check_mode"] = check_mode
        for audit_only in [False, True]:
            context[f"windows_manage_stig_{version}_audit_only"] = audit_only
            expected_mode = (
                "audit"
                if check_mode or (canonical and audit_only)
                else "remediation"
            )
            assert (
                env.from_string(report_data["execution_mode"]).render(context)
                == expected_mode
            )
            rendered_html = env.from_string(html_mode).render(context)
            assert ("AUDIT ONLY" in rendered_html) == (
                expected_mode == "audit"
            )
            # Banners must use the same OS-local switch as the JSON report.
            for task in main + report:
                messages = task.get("ansible.builtin.debug", {}).get("msg", [])
                if isinstance(messages, list):
                    for message in messages:
                        if isinstance(message, str) and message.startswith(
                            "Execution Mode:"
                        ):
                            rendered = env.from_string(message).render(context)
                            assert (
                                "Audit" in rendered or "AUDIT" in rendered
                            ) == (expected_mode == "audit")
    context["windows_manage_stig_validation_summary"] = {"secure_boot": None}
    firmware = env.from_string(html_secure_boot).render(context)
    expected_firmware = (
        "Not assessed in prerequisite checks"
        if canonical and version != "2019"
        else "Disabled"
    )
    assert f"<td>{expected_firmware}</td>" in firmware
for metadata in [{}, {"version": "V3R9"}]:
    assert (
        int(age.render(windows_manage_stig_benchmark_metadata=metadata)) == 60
    )
print(
    f"Validated {route_cases} OS/category routes, "
    "OS-local defaults and reporting switches"
)
