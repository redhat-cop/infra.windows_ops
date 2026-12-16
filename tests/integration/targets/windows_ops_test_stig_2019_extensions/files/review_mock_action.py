"""Native I/O doubles for the 2019 production-task regressions."""
import json
import os
from pathlib import Path

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        path = Path(os.environ["STIG_2019_REVIEW_STATE"])
        state = json.loads(path.read_text())
        action = self._task.action.rsplit(".", 1)[-1]
        args = self._task.args
        result["changed"] = False
        check = self._task.check_mode
        if action == "win_powershell":
            script = args.get("path", "").rsplit("/", 1)[-1]
            if script in ("dc_certificate_2019.ps1", "dc_storage_2019.ps1",
                          "krbtgt_2019.ps1", "type1_2019.ps1",
                          "dc_dedicated_2019.ps1"):
                state.setdefault("native_calls", []).append(script)
                if args.get("parameters", {}).get("Apply"):
                    result["changed"] = not state.get("compliant", False)
                    if result["changed"] and not check:
                        state["writes"].append(script)
                        if script == "krbtgt_2019.ps1":
                            state["phase2_pending"] = True
                        else:
                            state["compliant"] = True
                result["result"] = {
                    "assessment_complete": state.get("complete", True),
                    "applicable": state.get("applicable", True),
                    "compliant": state.get("compliant", False),
                    "observed": {
                        "compliant": state.get("compliant", False),
                        "phase2_pending": state.get("phase2_pending", False),
                    },
                    "remove_roles": [] if state.get("compliant") else
                    ["Web-Server"],
                    "remove_products": [] if state.get("compliant") else
                    ["owned-fixture-product"],
                }
            elif script == "forwarding_2019.ps1":
                mode = args["parameters"]["Mode"]
                state.setdefault("modes", []).append(mode)
                if mode == "ProbeSource" and not check:
                    state["renewed"] = state.get("registration_waited", False)
                    result["changed"] = True
                if mode == "ApplyCollector" and not check:
                    result["changed"] = not state.get("subscription", False)
                    state["subscription"] = True
                if mode == "ApplySource" and not check:
                    result["changed"] = not state.get("channel_read", False)
                    state["channel_read"] = True
                if mode == "ReadSource":
                    result["result"] = {
                        "execution_check_mode": bool(check),
                        "probe": {"token": "existing-proof"},
                        "manager": "owned-fixture HTTPS collector",
                        "policy_valid": state.get("policy", False),
                        "service_running": True,
                        "security_channel_readable": state.get(
                            "channel_read", False),
                    }
                elif mode == "ReadCollector":
                    if args["parameters"].get("RuntimeOnly"):
                        state["registration_waited"] = state.get(
                            "registration_ready", True)
                    result["result"] = {
                        "delivered": state.get("renewed", False),
                        "security_event_delivered": state.get(
                            "security_event_delivered", True),
                        "runtime_healthy": state.get(
                            "registration_ready", True),
                        "subscription_valid": state.get("subscription", False),
                    }
                if result["changed"]:
                    state["writes"].append(mode)
            elif script == "prepare_artifact_directory_2019.ps1":
                result["result"] = {}
            elif script == "read_firewall.ps1":
                result["result"] = {
                    "service_running": state["service"],
                    "profiles": [
                        {"name": name, "enabled": state["firewall"],
                         "policy_exists": False, "policy_enabled": None}
                        for name in ("Domain", "Private", "Public")
                    ],
                }
            elif script == "read_fim_2019.ps1":
                result["result"] = {
                    "compliant": False, "configured": True,
                    "running": True, "observed": {},
                }
            elif script == "read_probe.ps1":
                result["result"] = {
                    "compliant": state.get("effective", False),
                    "value": state.get("effective", False),
                }
            elif "Get-ComputerInfo" in args.get("script", ""):
                result["result"] = {
                    "uuid": "owned-system", "mode": "Bios",
                    "secure_boot": False, "gpt_boot_disk": True,
                    "efi_system_partition": True,
                }
            elif "account_absent" in args.get("script", ""):
                result["result"] = {
                    "account_absent": not state["account"],
                    "profile_absent": not state["profile"],
                }
            else:
                raise AssertionError("Unexpected native script: " + script)
        elif action in ("win_feature", "win_package"):
            result["changed"] = not state.get("compliant", False)
            if result["changed"] and not check:
                state["compliant"] = True
                state["writes"].append(action)
        elif action == "win_regedit" and state.get("scenario") == "forwarding":
            result["changed"] = not state.get("policy", False)
            if not check:
                state["policy"] = True
                if result["changed"]:
                    state["writes"].append(action)
        elif action == "win_command" and state.get("scenario") == "forwarding":
            assert args["argv"] == ["gpupdate.exe", "/target:computer",
                                    "/force", "/wait:60"], args
            assert not check, (
                "Policy refresh ran in a task-level check context")
            state["policy_refreshes"] = state.get("policy_refreshes", 0) + 1
            state["writes"].append("policy_refresh")
            result.update(rc=0, stdout="Owned I/O boundary", stderr="")
        elif action == "win_service" and state.get("scenario") == "forwarding":
            key = "service_" + args["name"]
            result["changed"] = not state.get(key, True)
            if not check and result["changed"]:
                state[key] = True
                state["writes"].append(args["name"])
        elif action in ("win_service", "win_firewall"):
            key = "service" if action == "win_service" else "firewall"
            result["changed"] = not state[key]
            if not check:
                state[key] = True
                state["writes"].append(action)
        elif action in ("win_user_profile", "win_user"):
            key = "profile" if action == "win_user_profile" else "account"
            state["attempts"].append(action)
            if state.get("fail_" + key):
                result.update(failed=True, msg="Injected owned removal error")
            else:
                result["changed"] = state[key]
                state[key] = False
        elif action == "uri":
            url = args["url"]
            system = "/redfish/v1/Systems/fixture"
            if url.endswith(system):
                result["json"] = {
                    "UUID": "owned-system",
                    "Bios": {"@odata.id": system + "/Bios"},
                    "SecureBoot": {"@odata.id": system + "/SecureBoot"},
                }
            elif url.endswith("/Bios"):
                result["json"] = {"@Redfish.Settings": {
                    "SettingsObject": {"@odata.id": state.get(
                        "settings_uri", system + "/Bios/Settings")}}}
            elif url.endswith("/Bios/Settings"):
                result["json"] = {"Attributes": {"BootMode": state["pending"]}}
            elif url.endswith("/SecureBoot"):
                result["json"] = {"SecureBootEnable": state["pending"]}
            else:
                raise AssertionError("Unexpected controller URL: " + url)
        elif action == "redfish_config":
            state["writes"].append(action)
            result["changed"] = True
            if not state.get("discard_write"):
                state["pending"] = ("Uefi" if args["command"] ==
                                    "SetBiosAttributes" else True)
        elif action == "win_reboot":
            state["writes"].append(action)
            state["effective"] = True
            result["changed"] = True
        else:
            raise AssertionError("Unexpected native action: " + action)
        path.write_text(json.dumps(state))
        return result
