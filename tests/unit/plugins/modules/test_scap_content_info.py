"""Exercise the public module contract as well as the parser tests."""

from contextlib import ExitStack
from pathlib import Path
from importlib.util import module_from_spec, spec_from_file_location
from unittest.mock import MagicMock, patch
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

import pytest

from ansible_collections.infra.windows_ops.plugins.modules import (
    scap_content_info,
)


class ModuleExit(Exception):
    """Match Ansible's nonreturning JSON exit methods."""


@pytest.mark.parametrize("check_mode", [False, True])
def test_read_only_module_contract(check_mode):
    module = MagicMock()
    module.params = {
        "path": "source.zip",
        "benchmark_id": "native",
        "benchmark_version": "1",
    }
    module.check_mode = check_mode
    module.exit_json.side_effect = ModuleExit
    result = {"rule_count": 216, "statuses": {}}
    with ExitStack() as stack:
        constructor = stack.enter_context(
            patch.object(
                scap_content_info, "AnsibleModule", return_value=module
            )
        )
        inspect = stack.enter_context(
            patch.object(
                scap_content_info, "inspect_scap", return_value=result
            )
        )
        stack.enter_context(pytest.raises(ModuleExit))
        scap_content_info.main()
    assert constructor.call_args.kwargs["supports_check_mode"] is True
    assert (
        constructor.call_args.kwargs["argument_spec"]["expected_targets"][
            "elements"
        ]
        == "str"
    )
    inspect.assert_called_once_with(**module.params)
    module.exit_json.assert_called_once_with(changed=False, **result)
    module.fail_json.assert_not_called()


@pytest.mark.parametrize(
    "error", [OSError, ValueError, ParseError, BadZipFile, RuntimeError]
)
def test_invalid_artifacts_fail_without_returning_a_success(error):
    module = MagicMock()
    module.params = {}
    module.fail_json.side_effect = ModuleExit
    with ExitStack() as stack:
        stack.enter_context(
            patch.object(
                scap_content_info, "AnsibleModule", return_value=module
            )
        )
        stack.enter_context(
            patch.object(
                scap_content_info,
                "inspect_scap",
                side_effect=error("invalid artifact"),
            )
        )
        stack.enter_context(pytest.raises(ModuleExit))
        scap_content_info.main()
    module.fail_json.assert_called_once_with(
        msg="SCAP validation failed: invalid artifact"
    )
    module.exit_json.assert_not_called()


def test_executable_entrypoint_reads_an_actual_official_package():
    root = Path(__file__).parents[4]
    source = (
        root
        / "tests/integration/targets/windows_ops_test_scap_content_info/files"
        / "U_MS_Windows_Server_2022_V2R11_STIG_SCAP_1-3_Benchmark.zip"
    )
    module = MagicMock()
    module.params = {
        "path": str(source),
        "benchmark_id": (
            "xccdf_mil.disa.stig_benchmark_MS_Windows_Server_2022_STIG"
        ),
        "benchmark_version": "002.011",
    }
    module.exit_json.side_effect = ModuleExit
    with ExitStack() as stack:
        stack.enter_context(
            patch(
                "ansible.module_utils.basic.AnsibleModule", return_value=module
            )
        )
        stack.enter_context(pytest.raises(ModuleExit))
        spec = spec_from_file_location(
            "__main__", root / "plugins/modules/scap_content_info.py"
        )
        spec.loader.exec_module(module_from_spec(spec))
    assert module.exit_json.call_args.kwargs["changed"] is False
    assert module.exit_json.call_args.kwargs["rule_count"] == 216
