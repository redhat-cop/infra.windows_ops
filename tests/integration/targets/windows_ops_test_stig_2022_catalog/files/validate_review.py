"""Run production task regressions with real Ansible variable precedence."""

import copy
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


def run_play(play, env, extra=None, check=False):
    executable = shutil.which("ansible-playbook", path=env.get("PATH"))
    if executable is None:
        raise RuntimeError("ansible-playbook was not found on PATH")
    inventory = Path(env["STIG_REVIEW_STATE"]).with_name("inventory")
    command = [executable, "-i", str(inventory), str(play)]
    if extra:
        command += ["--extra-vars", json.dumps(extra)]
    if check:
        command += ["--check"]
    result = subprocess.run(
        command,
        env=env,
        cwd=play.parent,
        text=True,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout


with tempfile.TemporaryDirectory(prefix="stig-2022-review-") as folder:
    temp = Path(folder)
    collections = temp / "collections/ansible_collections"
    infra = collections / "infra"
    infra.mkdir(parents=True)
    (infra / "windows_ops").symlink_to(root, target_is_directory=True)
    for collection, names in (
        (
            "ansible/windows",
            (
                "win_user_right",
                "win_powershell",
                "win_service",
                "win_regedit",
                "win_feature",
                "win_package",
                "win_group_membership",
            ),
        ),
        ("microsoft/ad", ("group", "user")),
    ):
        plugins = collections / collection / "plugins"
        for kind in ("action", "modules"):
            (plugins / kind).mkdir(parents=True)
        for name in names:
            shutil.copyfile(
                fixtures / "review_mock_action.py",
                plugins / "action" / (name + ".py"),
            )
            (plugins / "modules" / (name + ".py")).write_text("")
    state_path = temp / "state.json"
    (temp / "inventory").write_text(
        "[all]\nsource ansible_connection=local\n"
        "collector ansible_connection=local\n"
    )
    env = dict(
        os.environ,
        STIG_REVIEW_STATE=str(state_path),
        ANSIBLE_COLLECTIONS_PATH=str(temp / "collections"),
        ANSIBLE_LOCAL_TEMP=str(temp / "ansible-local"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_FORCE_COLOR="0",
    )
    required = ["S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-519"]
    other = "S-1-5-21-1-2-3-1234"
    cases = [
        # audit, approval, domain, initial, status, changed, withheld, action
        (False, False, True, [], "FAIL", False, True, None),
        (False, True, True, [], "PASS", True, False, "add"),
        (True, True, True, [], "FAIL", False, False, None),
        (False, True, True, required + [other], "MANUAL", False, False, None),
        (False, True, False, [other], "PASS", True, False, "set"),
        (False, True, False, [], "PASS", False, False, None),
        (
            False,
            True,
            True,
            [required[0], other],
            "MANUAL",
            True,
            False,
            "add",
        ),
    ]
    for case in cases:
        (
            audit,
            approval,
            domain,
            actual,
            status,
            changed,
            withheld,
            action,
        ) = case
        state_path.write_text(
            json.dumps(
                {
                    "actual": actual,
                    "expected": required if domain else [],
                    "writes": [],
                    "modes": [],
                }
            )
        )
        run_play(
            fixtures / "review_gate.yml",
            env,
            {
                # Extra vars are essential: include vars cannot override them.
                "windows_manage_stig_2022_audit_only": audit,
                "windows_manage_stig_2022_allow_disruptive": approval,
                "fixture_domain": domain,
                "fixture_status": status,
                "fixture_changed": changed,
                "fixture_withheld": withheld,
            },
        )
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

    manager = "mock HTTPS collector"
    manager_cases = [
        ({}, "1"),
        ({"1": "other collector"}, "2"),
        ({"1": "other collector", "2": manager}, "2"),
        ({"1": "other collector", "3": "third collector"}, "2"),
    ]
    for managers, slot in manager_cases:
        state_path.write_text(
            json.dumps(
                {
                    "modes": [],
                    "writes": [],
                    "managers": managers,
                    "manager_name": slot,
                }
            )
        )
        run_play(fixtures / "review_forwarding.yml", env)
        state = json.loads(state_path.read_text())
        assert state["managers"] == dict(managers, **{slot: manager}), state
        expected_writes = int(manager not in managers.values())
        assert len(state["writes"]) == expected_writes, state
        run_play(fixtures / "review_forwarding.yml", env)
        assert (
            len(json.loads(state_path.read_text())["writes"])
            == expected_writes
        )
    for audit, check in ((True, False), (False, True)):
        state_path.write_text(
            json.dumps(
                {
                    "modes": [],
                    "writes": [],
                    "managers": {"1": "other collector"},
                    "manager_name": "2",
                }
            )
        )
        run_play(
            fixtures / "review_forwarding.yml",
            env,
            {"fixture_audit": audit, "fixture_status": "FAIL"},
            check=check,
        )
        state = json.loads(state_path.read_text())
        assert (
            state["managers"] == {"1": "other collector"}
            and not state["writes"]
        ), state

    compliant_policy = {
        "BackupDirectory": 2,
        "PasswordAgeDays": 30,
        "PasswordLength": 20,
        "PasswordComplexity": 4,
        "AdministratorAccountName": "",
        "UnrelatedSetting": 7,
    }
    laps_cases = [
        ({"BackupDirectory": 1}, ["BackupDirectory"], {"BackupDirectory": 2}),
        (
            {"PasswordAgeDays": 365},
            ["PasswordAgeDays"],
            {"PasswordAgeDays": 180},
        ),
        ({"PasswordLength": 8}, ["PasswordLength"], {"PasswordLength": 14}),
        ({}, [], {}),
    ]
    for updates, invalid, repaired in laps_cases:
        initial = dict(compliant_policy, **updates)
        state_path.write_text(
            json.dumps({"policy": initial, "invalid": invalid, "writes": []})
        )
        run_play(fixtures / "review_laps.yml", env, {"fixture_valid": True})
        state = json.loads(state_path.read_text())
        assert state["policy"] == dict(initial, **repaired), state
        assert sorted(write["name"] for write in state["writes"]) == sorted(
            invalid
        ), state
        run_play(fixtures / "review_laps.yml", env, {"fixture_valid": True})
        assert len(json.loads(state_path.read_text())["writes"]) == len(
            invalid
        )
    for audit, check in ((True, False), (False, True)):
        initial = dict(compliant_policy, BackupDirectory=1)
        state_path.write_text(
            json.dumps(
                {
                    "policy": initial,
                    "invalid": ["BackupDirectory"],
                    "writes": [],
                }
            )
        )
        run_play(
            fixtures / "review_laps.yml",
            env,
            {"fixture_valid": False, "fixture_audit": audit},
            check=check,
        )
        state = json.loads(state_path.read_text())
        assert state["policy"] == initial and not state["writes"], state

    before = [
        {
            "volume_id": "fixture-volume",
            "required": True,
            "volume_status": "EncryptionInProgress",
            "protection": "Off",
            "method": "XtsAes256",
            "percentage": 50,
            "compliant": False,
            "key_protectors": [],
        }
    ]
    protector = copy.deepcopy(before)
    protector[0]["key_protectors"] = [
        {"id": "{fixture-recovery-id}", "type": "RecoveryPassword"}
    ]
    progress = copy.deepcopy(before)
    progress[0]["percentage"] = 51
    bitlocker_cases = [
        # mutation, after state, feature present, audit, check,
        # expected change, external progress
        (True, protector, True, False, False, True, False),
        (False, before, True, False, False, False, False),
        (False, progress, True, False, False, False, True),
        (True, before, True, False, False, False, False),
        (False, before, False, False, False, True, False),
        (True, protector, True, True, False, False, False),
        (True, protector, True, False, True, False, False),
    ]
    for (
        applied,
        after,
        feature,
        audit,
        check,
        changed,
        external,
    ) in bitlocker_cases:
        state_path.write_text(
            json.dumps(
                {
                    "observed": before,
                    "after_observed": after,
                    "apply_changed": applied,
                    "feature_available": feature,
                    "writes": [],
                    "external_progress": external,
                }
            )
        )
        expected = (
            after
            if external or (applied and not audit and not check)
            else before
        )
        run_play(
            fixtures / "review_bitlocker.yml",
            env,
            {
                "fixture_audit": audit,
                "fixture_changed": changed,
                "fixture_observed": expected,
            },
            check=check,
        )
        state = json.loads(state_path.read_text())
        if audit or check:
            assert state["observed"] == before and not state["writes"], state

    # Exercise real automatic argument validation using the production role's
    # defaults and metadata, with a native-free entrypoint. The old partial
    # main spec rejects these established direct roles: parameters.
    contract = (
        temp
        / "contract/ansible_collections/infra/windows_ops"
        / "roles/windows_manage_stig"
    )
    for part in ("defaults", "meta"):
        shutil.copytree(role / part, contract / part)
    (contract / "tasks").mkdir()
    (contract / "tasks/main.yml").write_text(
        "---\n- name: Verify direct role parameters survived validation\n"
        "  ansible.builtin.assert:\n    that:\n"
        "      - windows_manage_stig_only_rules == ['V-254437']\n"
        "      - windows_manage_stig_2019_audit_only | bool\n"
        "      - windows_manage_stig_2022_audit_only | bool\n"
    )
    interface = temp / "contract/interface.yml"
    interface.write_text(
        "---\n- hosts: source\n  gather_facts: false\n  roles:\n"
        "    - role: infra.windows_ops.windows_manage_stig\n"
        "      windows_manage_stig_only_rules: [V-254437]\n"
        "      windows_manage_stig_2019_audit_only: true\n"
        "      windows_manage_stig_2022_audit_only: true\n"
    )
    env["ANSIBLE_COLLECTIONS_PATH"] = str(temp / "contract")
    run_play(interface, env)
print(
    json.dumps(
        {
            "approval_and_source_cases": len(cases),
            "stale_forwarding_proof": "renewed",
            "direct_role_parameters": "accepted",
            "collector_preservation_cases": len(manager_cases) + 2,
            "laps_preservation_cases": len(laps_cases) + 2,
            "bitlocker_finding_cases": len(bitlocker_cases),
            "native_security_writes": 0,
        }
    )
)
