"""Exercise production 2019 tasks with real Ansible and isolated I/O."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import yaml


ROOT = Path(sys.argv[1]).resolve()
FIXTURES = Path(__file__).resolve().parent
ROLE = ROOT / "roles/windows_manage_stig"
CATEGORIES = ["account_policies", "audit_policies", "user_rights",
              "security_options", "registry_settings", "system_services",
              "manual_controls"]


def dispatch(vid, domain=False):
    return [
        {"name": "Load the production descriptor and defaults",
         "ansible.builtin.include_role": {
             "name": "infra.windows_ops.windows_manage_stig",
             "tasks_from": "2019/prepare.yml",
             "vars_from": "stig_2019_v3r9.yml", "public": True},
         "vars": {
             "windows_manage_stig_system_info": {
                 "DomainRole": 5 if domain else 2,
                 "InstallationType": "Server"},
             "windows_manage_stig_categories": CATEGORIES,
             "windows_manage_stig_only_rules": [vid],
             "windows_manage_stig_skip_rules": []}},
        {"name": "Initialize isolated findings",
         "ansible.builtin.set_fact": {
             "windows_manage_stig_results": [],
             "windows_manage_stig_is_domain_controller": domain}},
        {"name": "Execute the production rule dispatcher",
         "ansible.builtin.include_role": {
             "name": "infra.windows_ops.windows_manage_stig",
             "tasks_from": "2019/rule.yml"},
         "vars": {"windows_manage_stig_2019_control":
                  "{{ windows_manage_stig_2019_selected_rules | first }}"}},
    ]


def require(expressions):
    return {"name": "Assert the independently observed outcome",
            "ansible.builtin.assert": {"that": expressions}}


with tempfile.TemporaryDirectory(prefix="stig-2019-review-") as folder:
    temp = Path(folder)
    collections = temp / "collections/ansible_collections"
    copied = collections / "infra/windows_ops/roles/windows_manage_stig"
    shutil.copytree(ROLE, copied)
    # Replace only the HTTP I/O boundary in the isolated copy. All dispatcher,
    # approval, task conditions, read-back and result expressions stay intact.
    redfish = copied / "tasks/2019/checks/firmware_redfish_2019.yml"
    redfish.write_text(redfish.read_text().replace(
        "ansible.builtin.uri:", "stig_review.native.uri:"))
    for namespace, collection, names in (
        ("ansible", "windows", ("win_powershell", "win_firewall",
                                "win_service", "win_regedit", "win_reboot",
                                "win_user_profile", "win_user", "win_copy",
                                "win_feature", "win_package", "win_command")),
        ("community", "general", ("redfish_config",)),
        ("community", "windows", ("win_scheduled_task",)),
        ("stig_review", "native", ("uri",)),
    ):
        plugins = collections / namespace / collection / "plugins"
        for kind in ("action", "modules"):
            (plugins / kind).mkdir(parents=True)
        for name in names:
            shutil.copyfile(FIXTURES / "review_mock_action.py",
                            plugins / "action" / (name + ".py"))
            (plugins / "modules" / (name + ".py")).write_text("")
    inventory = temp / "inventory"
    inventory.write_text("fixture ansible_connection=local\n"
                         "collector ansible_connection=local\n")
    state_path = temp / "state.json"
    env = dict(os.environ, STIG_2019_REVIEW_STATE=str(state_path),
               ANSIBLE_COLLECTIONS_PATH=str(temp / "collections"),
               ANSIBLE_LOCAL_TEMP=str(temp / "ansible-local"),
               ANSIBLE_NOCOLOR="1", ANSIBLE_FORCE_COLOR="0")
    cases = 0

    def run(tasks, initial, extra=None, variables=None, check=False,
            good=True):
        global cases
        cases += 1
        state_path.write_text(json.dumps(initial))
        play = temp / "play.yml"
        play.write_text(yaml.safe_dump([{
            "name": "Production Windows 2019 review regression",
            "hosts": "fixture", "gather_facts": False,
            "vars": variables or {}, "tasks": tasks}], sort_keys=False))
        # ansible-test may inject Python without a sibling CLI executable.
        cmd = [sys.executable, "-m", "ansible.cli.playbook",
               "-i", str(inventory), str(play)]
        if extra:
            cmd += ["--extra-vars", json.dumps(extra)]
        if check:
            cmd.append("--check")
        result = subprocess.run(cmd, env=env, text=True,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=180,
                                check=False)
        assert (result.returncode == 0) == good, result.stdout
        return json.loads(state_path.read_text())

    for audit, approval, check, initial_ok, status, changed, withheld in (
        (False, False, False, False, "FAIL", False, True),
        (False, True, False, False, "PASS", True, False),
        (True, True, False, False, "FAIL", False, False),
        (False, False, True, False, "FAIL", False, False),
        (False, True, False, True, "PASS", False, False),
        (False, False, False, True, "PASS", False, True),
    ):
        tasks = dispatch("V-214936") + [require([
            "windows_manage_stig_results | length == 1",
            "windows_manage_stig_results[0].status == fixture_status",
            "windows_manage_stig_results[0].changed == fixture_changed",
            "windows_manage_stig_results[0].remediation_withheld | "
            "default(false) == fixture_withheld",
        ])]
        state = run(tasks, {"service": initial_ok, "firewall": initial_ok,
                            "writes": []}, check=check, extra={
            "windows_manage_stig_2019_audit_only": audit,
            "windows_manage_stig_2019_allow_disruptive": approval,
            "fixture_status": status, "fixture_changed": changed,
            "fixture_withheld": withheld})
        assert len(state["writes"]) == (2 if changed else 0), state
        assert state["service"] == (initial_ok or changed), state
        if changed:
            state["writes"] = []
            again = run(dispatch("V-214936") + [require([
                "windows_manage_stig_results[0].status == 'PASS'",
                "not windows_manage_stig_results[0].changed",
            ])], state, extra={
                "windows_manage_stig_2019_audit_only": False,
                "windows_manage_stig_2019_allow_disruptive": True})
            assert not again["writes"], again

    source = yaml.safe_load((ROLE / "vars/stig_2019_v3r9.yml").read_text())
    fim = next(c["stig_id"] for c in source["windows_manage_stig_2019_catalog"]
               if c["kind"] == "fim_2019")
    state = run(dispatch(fim) + [require([
        "windows_manage_stig_results[0].status == 'ERROR'",
        "'FIM task is running' in "
        "windows_manage_stig_results[0].remediation_notes",
    ])], {"writes": []}, extra={
        "windows_manage_stig_2019_audit_only": False,
        "windows_manage_stig_2019_allow_disruptive": True})
    assert not state["writes"], state

    for vid, initial_pending in (("V-205856", "Legacy"),
                                 ("V-205857", False)):
        options = {vid: {"redfish": {
            "baseuri": "controller.invalid", "resource_id": "fixture",
            "username": "owned-fixture", "password": "not-a-credential"},
            "maintenance_reference": "owned-fixture",
            "backup_reference": "owned-fixture", "reboot": False}}
        extra = {"windows_manage_stig_2019_audit_only": False,
                 "windows_manage_stig_2019_allow_disruptive": True,
                 "windows_manage_stig_2019_rule_options": options}
        tasks = dispatch(vid) + [require([
            "windows_manage_stig_results[0].status == 'FAIL'",
            "windows_manage_stig_results[0].changed",
            "windows_manage_stig_results[0].pending_reboot",
        ])]
        state = run(tasks, {"writes": [], "pending": initial_pending},
                    extra=extra)
        assert state["writes"] == ["redfish_config"], state
        state["writes"] = []
        state = run(dispatch(vid) + [require([
            "windows_manage_stig_results[0].status == 'FAIL'",
            "not windows_manage_stig_results[0].changed",
            "windows_manage_stig_results[0].pending_reboot",
        ])], state, extra=extra)
        assert not state["writes"], state
        options[vid]["reboot"] = True
        rebooted = run(dispatch(vid) + [require([
            "windows_manage_stig_results[0].status == 'PASS'",
            "windows_manage_stig_results[0].changed",
            "not windows_manage_stig_results[0].pending_reboot",
        ])], state, extra=extra)
        assert rebooted["writes"] == ["win_reboot"], rebooted
        options[vid]["reboot"] = False
        state = run(dispatch(vid) + [require([
            "windows_manage_stig_results[0].status == 'ERROR'",
        ])], {"writes": [], "pending": initial_pending,
              "discard_write": True}, extra=extra)
        assert state["writes"] == ["redfish_config"], state
        if vid == "V-205856":
            state = run(dispatch(vid) + [require([
                "windows_manage_stig_results[0].status == 'ERROR'",
            ])], {"writes": [], "pending": initial_pending,
                  "settings_uri": "https://other.invalid/Settings"},
                extra=extra)
            assert not state["writes"], state

    # Exercise every new DC dispatcher with real extra-vars precedence,
    # independent after-reads, check mode and explicit source applicability.
    for vid in ("V-205645", "V-205646", "V-205695", "V-205723", "V-205877"):
        guard_cases = ((False, False, False), (True, True, False),
                       (False, True, True), (False, True, False))
        for audit, approval, check in guard_cases:
            applied = not audit and approval and not check
            status = "PASS" if applied and vid != "V-205877" else "FAIL"
            extra = {"windows_manage_stig_2019_audit_only": audit,
                     "windows_manage_stig_2019_allow_disruptive": approval,
                     "fixture_status": status, "fixture_changed": applied}
            state = run(dispatch(vid, domain=True) + [require([
                "windows_manage_stig_results[0].status == fixture_status",
                "windows_manage_stig_results[0].changed == fixture_changed",
            ])], {"writes": [], "compliant": False}, extra=extra,
                check=check)
            assert bool(state["writes"]) == applied, state
            if applied and vid != "V-205877":
                state["writes"] = []
                state = run(dispatch(vid, domain=True) + [require([
                    "windows_manage_stig_results[0].status == 'PASS'",
                    "not windows_manage_stig_results[0].changed",
                ])], state, extra=extra)
                assert not state["writes"], state
        state = run(dispatch(vid) + [require([
            "windows_manage_stig_results[0].status == 'NOT_APPLICABLE'",
        ])], {"writes": []})
        assert not state.get("native_calls"), state

    for complete, applicable, status in ((False, True, "MANUAL"),
                                         (True, False, "NOT_APPLICABLE")):
        state = run(dispatch("V-205818", domain=True) + [require([
            "windows_manage_stig_results[0].status == fixture_status",
            "not windows_manage_stig_results[0].changed",
            "not windows_manage_stig_results[0]."
            "automated_remediation_available",
        ])], {"writes": [], "complete": complete, "applicable": applicable},
            extra={"fixture_status": status})
        assert not state["writes"], state

    forwarding = [{
        "name": "Execute production real-time forwarding tasks",
        "ansible.builtin.include_role": {
            "name": "infra.windows_ops.windows_manage_stig",
            "tasks_from": "2019/checks/forwarding_2019.yml"},
        "vars": {
            "windows_manage_stig__2019_control_audit_only": False,
            "windows_manage_stig__2019_options": {"realtime": {
                "collector": "collector",
                "collector_fqdn": "collector.example.test",
                "approval_reference": "owned-fixture",
                "channels": ["Security"],
            }},
        },
    }, require(["windows_manage_stig_2019_result.status == 'PASS'"])]
    state = run(forwarding, {"scenario": "forwarding", "writes": []})
    assert state["modes"].count("ProbeSource") == 1, state
    assert state["modes"].count("ReadCollector") == 3, state
    state["modes"], state["writes"] = [], []
    state = run(forwarding, state)
    assert "ProbeSource" not in state["modes"], state
    assert not state["writes"], state
    run(forwarding[:-1] + [require([
        "windows_manage_stig_2019_result.status == 'FAIL'",
    ])], {"scenario": "forwarding", "writes": [], "policy": True,
          "subscription": True, "channel_read": True, "renewed": True,
          "security_event_delivered": False})
    unregistered = run(forwarding[:-1] + [require([
        "windows_manage_stig_2019_result.status == 'FAIL'",
    ])], {"scenario": "forwarding", "writes": [], "policy": True,
          "subscription": True, "channel_read": True, "renewed": False,
          "registration_ready": False})
    assert "ProbeSource" not in unregistered["modes"], unregistered
    for repair in ("probe", "Wecsvc", "WinRM"):
        initial = {"scenario": "forwarding", "writes": [], "policy": True,
                   "subscription": True, "channel_read": True,
                   "renewed": repair != "probe"}
        if repair != "probe":
            initial["service_" + repair] = False
        checked = forwarding[:-1] + [require([
            "windows_manage_stig_2019_result.status == 'PASS'",
            "windows_manage_stig_2019_result.changed",
        ])]
        run(checked, initial)

    # The task keyword can enable check mode while the play-level magic
    # variable remains false. Native execution evidence must still block both
    # probes and the explicitly requested computer-policy refresh.
    refreshing = json.loads(json.dumps(forwarding))
    refreshing[0]["vars"]["windows_manage_stig__2019_options"][
        "realtime"]["refresh_source_policy"] = True
    refreshing[0]["ansible.builtin.include_role"]["apply"] = {
        "check_mode": True}
    checks = refreshing[:-1] + [require([
        "windows_manage_stig_2019_result.status == 'FAIL'",
        "not windows_manage_stig_2019_result.changed",
    ])]
    for global_check in (False, True):
        state = run(checks, {"scenario": "forwarding", "writes": []},
                    check=global_check)
        assert not state["writes"], state
        assert not state.get("policy_refreshes"), state
        assert "ProbeSource" not in state["modes"], state
    refreshing[0]["ansible.builtin.include_role"]["apply"] = {
        "check_mode": False}
    state = run(refreshing, {"scenario": "forwarding", "writes": []})
    assert state["policy_refreshes"] == 1, state
    state["writes"] = []
    state = run(refreshing, state)
    assert state["policy_refreshes"] == 1, state
    assert not state["writes"], state

    native = ROOT / ("tests/integration/targets/"
                     "windows_ops_test_windows_manage_stig/tasks/2019/")
    extension = yaml.safe_load((native / "extensions.yml").read_text())
    removal = "Remove only the owned user profile before removing its account"
    cleanup = next(task["always"] for task in extension
                   if any(t["name"] == removal
                          for t in task.get("always", [])))
    verification = "Require exact owned identity/profile cleanup"
    end = next(i for i, task in enumerate(cleanup)
               if task["name"] == verification)
    for failure in (None, "profile", "account"):
        initial = {"attempts": [], "account": True, "profile": True}
        if failure:
            initial["fail_" + failure] = True
        variables = {
            "stig_2019_extension_context": {
                "result": {"fixture_name": "owned-fixture"}},
            "stig_2019_extension_owned_identity": {
                "result": {"sid": "S-1-5-21-1-2-3-1234"}},
        }
        state = run(cleanup[:end + 1], initial, good=failure is None,
                    variables=variables)
        assert state["attempts"] == ["win_user_profile", "win_user"], state
        assert state["account"] == (failure == "account"), state
        assert state["profile"] == (failure == "profile"), state

print(json.dumps({"production_task_cases": cases,
                  "extra_vars_precedence": "enforced",
                  "pending_firmware_readback": "verified",
                  "cleanup_failure_injection": "verified",
                  "native_security_operations": 0}))
