"""Mock Windows actions for controller regressions."""

import json
import os
from pathlib import Path
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        path = Path(os.environ["STIG_REVIEW_STATE"])
        state = json.loads(path.read_text())
        name = self._task.action.rsplit(".", 1)[-1]
        args = self._task.args
        result.update(changed=False)
        if name == "win_user_right":
            state["writes"].append(args)
            users = args["users"]
            state["actual"] = (
                sorted(set(state["actual"] + users))
                if args["action"] == "add"
                else users
            )
            result["changed"] = True
        elif name == "win_regedit":
            values = state.setdefault(
                (
                    "managers"
                    if "SubscriptionManager" in args["path"]
                    else "policy"
                ),
                {},
            )
            data = (
                int(args["data"])
                if args["type"] in ("dword", "qword")
                else args["data"]
            )
            result["changed"] = values.get(args["name"]) != data
            if result["changed"] and not self._play_context.check_mode:
                values[args["name"]] = data
                state["writes"].append(args)
        elif name == "win_feature":
            result["changed"] = not state["feature_available"]
            result["reboot_required"] = False
            if not self._play_context.check_mode:
                state["feature_available"] = True
        elif name == "win_powershell":
            script = args["path"].rsplit("/", 1)[-1]
            if script == "read_policy.ps1":
                result["result"] = {
                    "value": state["actual"],
                    "expected_sids": state["expected"],
                    "expected_names": state["expected"],
                    "policy_scope": "mock effective domain/local policy",
                }
            elif script == "prepare_artifact_directory_2022.ps1":
                result["result"] = {}
            elif script == "forwarding_2022.ps1":
                mode = args["parameters"]["Mode"]
                state["modes"].append(mode)
                if mode == "ProbeSource":
                    state["renewed"] = True
                if mode == "ReadSource":
                    manager = "mock HTTPS collector"
                    managers = state.setdefault("managers", {"1": manager})
                    result["result"] = {
                        "probe": {"token": "existing-proof"},
                        "manager": manager,
                        "manager_value_name": state.get("manager_name", "1"),
                        "policy_valid": manager in managers.values(),
                        "service_running": True,
                        "security_channel_readable": True,
                    }
                else:
                    result["result"] = {
                        "delivered": state.get("renewed", False),
                        "runtime_healthy": True,
                        "subscription_valid": True,
                    }
            elif script == "laps_2022.ps1":
                targets = {
                    "BackupDirectory": 2,
                    "PasswordAgeDays": 180,
                    "PasswordLength": 14,
                    "PasswordComplexity": 4,
                    "AdministratorAccountName": "",
                }
                settings = [
                    {
                        "name": key,
                        "type": (
                            "string" if isinstance(value, str) else "dword"
                        ),
                        "value": value,
                        "compliant": key not in state["invalid"]
                        or state["policy"].get(key) == value,
                    }
                    for key, value in targets.items()
                ]
                valid = all(setting["compliant"] for setting in settings)
                result["result"] = {
                    "settings": settings,
                    "policy_valid": valid,
                    "compliant": valid,
                    "applicable": True,
                }
            elif script == "bitlocker_2022.ps1":
                state["reads"] = state.get("reads", 0) + (
                    not args["parameters"].get("Apply", False)
                )
                if state.get("external_progress") and state["reads"] >= 2:
                    state["observed"] = state["after_observed"]
                if args["parameters"].get("Apply"):
                    result["changed"] = state["apply_changed"]
                    if result["changed"] and not self._play_context.check_mode:
                        state["observed"] = state["after_observed"]
                        state["writes"].append({"action": "bitlocker"})
                result["result"] = {
                    "assessment_complete": True,
                    "applicable": True,
                    "compliant": False,
                    "observed": state["observed"],
                    "pending": [],
                    "feature_available": state["feature_available"],
                }
            else:
                raise AssertionError("Unexpected native script: " + script)
        elif name != "win_service":
            raise AssertionError("Unexpected native action: " + name)
        path.write_text(json.dumps(state))
        return result
