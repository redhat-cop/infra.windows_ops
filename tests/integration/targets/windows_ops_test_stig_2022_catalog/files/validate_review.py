"""Run production task regressions with real Ansible variable precedence."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

root = Path(sys.argv[1]).resolve()
fixtures = Path(__file__).resolve().parent
role = root / "roles/windows_manage_stig"


def run_play(play, env, extra=None):
    executable = shutil.which("ansible-playbook", path=env.get("PATH"))
    if executable is None:
        raise RuntimeError("ansible-playbook was not found on PATH")
    inventory = Path(env["STIG_REVIEW_STATE"]).with_name("inventory")
    command = [executable, "-i", str(inventory), str(play)]
    if extra:
        command += ["--extra-vars", json.dumps(extra)]
    result = subprocess.run(command, env=env, cwd=play.parent,
                            text=True, check=False,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=180)
    assert result.returncode == 0, result.stdout


with tempfile.TemporaryDirectory(prefix="stig-2022-review-") as folder:
    temp = Path(folder)
    collections = temp / "collections/ansible_collections"
    infra = collections / "infra"
    infra.mkdir(parents=True)
    (infra / "windows_ops").symlink_to(root, target_is_directory=True)
    windows = collections / "ansible/windows/plugins"
    for kind in ("action", "modules"):
        (windows / kind).mkdir(parents=True)
    for name in ("win_user_right", "win_powershell", "win_service",
                 "win_regedit"):
        shutil.copyfile(fixtures / "review_mock_action.py",
                        windows / "action" / (name + ".py"))
        (windows / "modules" / (name + ".py")).write_text("")
    state_path = temp / "state.json"
    (temp / "inventory").write_text(
        "[all]\nsource ansible_connection=local\n"
        "collector ansible_connection=local\n")
    env = dict(os.environ, STIG_REVIEW_STATE=str(state_path),
               ANSIBLE_COLLECTIONS_PATH=str(temp / "collections"),
               ANSIBLE_LOCAL_TEMP=str(temp / "ansible-local"),
               ANSIBLE_NOCOLOR="1", ANSIBLE_FORCE_COLOR="0")
    required = ["S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-519"]
    other = "S-1-5-21-1-2-3-1234"
    cases = [
        # audit, approval, domain, initial, status, changed, withheld, action
        (False, False, True, [], "FAIL", False, True, None),
        (False, True, True, [], "PASS", True, False, "add"),
        (True, True, True, [], "FAIL", False, False, None),
        (False, True, True, required + [other],
         "MANUAL", False, False, None),
        (False, True, False, [other], "PASS", True, False, "set"),
        (False, True, False, [], "PASS", False, False, None),
        (False, True, True, [required[0], other],
         "MANUAL", True, False, "add"),
    ]
    for case in cases:
        (audit, approval, domain, actual, status, changed,
         withheld, action) = case
        state_path.write_text(json.dumps({
            "actual": actual, "expected": required if domain else [],
            "writes": [], "modes": [],
        }))
        run_play(fixtures / "review_gate.yml", env, {
            # These MUST be extra vars: an include's vars cannot override them.
            "windows_manage_stig_2022_audit_only": audit,
            "windows_manage_stig_2022_allow_disruptive": approval,
            "fixture_domain": domain, "fixture_status": status,
            "fixture_changed": changed, "fixture_withheld": withheld,
        })
        state = json.loads(state_path.read_text())
        assert len(state["writes"]) == (1 if action else 0), state
        if action:
            assert state["writes"][0]["action"] == action, state
        if domain and other in actual:
            assert other in state["actual"], state
    state_path.write_text(json.dumps({"modes": [], "writes": []}))
    run_play(fixtures / "review_forwarding.yml", env)
    state = json.loads(state_path.read_text())
    assert state["modes"].count("ProbeSource") == 1, state
    assert state["modes"].count("ReadCollector") == 2, state

    # Exercise real automatic argument validation using the production role's
    # defaults and metadata, with a native-free entrypoint. The old partial
    # main spec rejects these established direct roles: parameters.
    contract = (temp / "contract/ansible_collections/infra/windows_ops"
                / "roles/windows_manage_stig")
    for part in ("defaults", "meta"):
        shutil.copytree(role / part, contract / part)
    (contract / "tasks").mkdir()
    (contract / "tasks/main.yml").write_text(
        "---\n- name: Verify direct role parameters survived validation\n"
        "  ansible.builtin.assert:\n    that:\n"
        "      - windows_manage_stig_only_rules == ['V-254437']\n"
        "      - windows_manage_stig_2019_audit_only | bool\n"
        "      - windows_manage_stig_2022_audit_only | bool\n")
    interface = temp / "contract/interface.yml"
    interface.write_text(
        "---\n- hosts: source\n  gather_facts: false\n  roles:\n"
        "    - role: infra.windows_ops.windows_manage_stig\n"
        "      windows_manage_stig_only_rules: [V-254437]\n"
        "      windows_manage_stig_2019_audit_only: true\n"
        "      windows_manage_stig_2022_audit_only: true\n")
    env["ANSIBLE_COLLECTIONS_PATH"] = str(temp / "contract")
    run_play(interface, env)
print(json.dumps({"approval_and_source_cases": len(cases),
                  "stale_forwarding_proof": "renewed",
                  "direct_role_parameters": "accepted",
                  "native_security_writes": 0}))
