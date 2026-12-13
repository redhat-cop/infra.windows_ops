"""Resolve native STIG task actions before contacting the disposable host."""

import json
from pathlib import Path
import re
import sys

from ansible.plugins.loader import init_plugin_loader, module_loader
import yaml


def actions(value):
    """Read task actions, including those inside block/rescue/always lists."""
    if isinstance(value, list):
        for item in value:
            yield from actions(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if re.fullmatch(r"[a-z_]+\.[a-z_]+\.[a-z_]+", key):
                yield key
            if key in ("block", "rescue", "always"):
                yield from actions(item)


repo = Path(sys.argv[1]).resolve()
init_plugin_loader(prefix_collections_path=[str(repo.parents[1])])
task_roots = [
    repo / "roles/windows_manage_stig/tasks",
    repo / "tests/integration/targets"
    / "windows_ops_test_windows_manage_stig/tasks",
]
references = {}
for root in task_roots:
    for path in sorted(root.rglob("*.yml")):
        for action in actions(yaml.safe_load(path.read_text())):
            references.setdefault(action, set()).add(
                str(path.relative_to(repo))
            )
missing = {
    action: sorted(paths)
    for action, paths in references.items()
    if not module_loader.find_plugin_with_context(action).resolved
}
assert not missing, json.dumps(missing, indent=2)
print(json.dumps({"resolved_actions": len(references)}))
