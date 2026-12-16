"""Exercise the actual shared dispatcher without another OS's private state."""

from itertools import combinations
from pathlib import Path
import sys

from ansible.plugins.filter.core import FilterModule
from jinja2 import Environment, StrictUndefined
import yaml

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
main = yaml.safe_load((role / "tasks/main.yml").read_text())
env = Environment(undefined=StrictUndefined)
env.filters.update(FilterModule().filters())
categories = [
    "account_policies",
    "audit_policies",
    "user_rights",
    "security_options",
    "registry_settings",
    "system_services",
    "manual_controls",
]
files = {c: c for c in categories}
files["user_rights"] = "user_rights_assignment"
cases = 0
for year in ["2019", "2022", "2025"]:
    for size in range(len(categories) + 1):
        for chosen in combinations(categories, size):
            context = {
                "windows_manage_stig_detected_version": year,
                "windows_manage_stig_categories": chosen,
                "windows_manage_stig_generate_report": True,
            }
            routes = []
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
                    routes.append(path)
                    if path == "2019/initialize.yml":
                        initialization = yaml.safe_load(
                            (role / "tasks" / path).read_text()
                        )
                        for prerequisite in initialization:
                            condition = prerequisite.get("when", "true")
                            if env.compile_expression(condition)(**context):
                                key = "ansible.builtin.include_tasks"
                                routes.append(prerequisite[key])
            for path in routes:
                assert path in [
                    "validate_system.yml",
                    "generate_report.yml",
                ] or path.startswith(year + "/"), (year, chosen, path)
            assert len(routes) == len(set(routes)), (year, chosen, routes)
            if year == "2019":
                order = [
                    "account_policies",
                    "security_options",
                    "audit_policies",
                    "user_rights",
                    "registry_settings",
                    "system_services",
                    "manual_controls",
                ]
                expected = [
                    "validate_system.yml",
                    "2019/initialize.yml",
                    "2019/prepare.yml",
                ]
                expected.extend(
                    f"2019/{files[c]}.yml" for c in order if c in chosen
                )
                expected.extend(["2019/metrics.yml", "generate_report.yml"])
                assert routes == expected, (chosen, routes, expected)
            cases += 1
for path in [
    *list((role / "tasks/2019").rglob("*.yml")),
    role / "vars/stig_2019_v3r9.yml",
]:
    text = path.read_text()
    assert "files/canonical/" not in text and "tasks/canonical/" not in text
    assert "windows_manage_stig_canonical_" not in text
print(
    f"Validated {cases} OS/category routes and isolated 2019 engine references"
)
