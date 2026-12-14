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
            state["actual"] = (sorted(set(state["actual"] + users))
                               if args["action"] == "add" else users)
            result["changed"] = True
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
                    result["result"] = {
                        "probe": {"token": "existing-proof"},
                        "manager": "mock HTTPS collector",
                        "policy_valid": True, "service_running": True,
                        "security_channel_readable": True,
                    }
                else:
                    result["result"] = {
                        "delivered": state.get("renewed", False),
                        "runtime_healthy": True, "subscription_valid": True,
                    }
            else:
                raise AssertionError("Unexpected native script: " + script)
        elif name not in ("win_service", "win_regedit"):
            raise AssertionError("Unexpected native action: " + name)
        path.write_text(json.dumps(state))
        return result
