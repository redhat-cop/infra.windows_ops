"""CIS source semantics, CFF parity and private publication regressions."""

from contextlib import ExitStack
import copy
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import jsonschema
import pytest

from ansible_collections.infra.windows_ops.plugins.module_utils import (
    cis_normalize as cis,
)
from ansible_collections.infra.windows_ops.plugins.modules import (
    normalize_cis,
)


class ModuleExit(Exception):
    """Model Ansible's exit interface."""


def write(path, value):
    path.write_text(json.dumps(value))
    return str(path)


def source_data(year="2022"):
    """Independent minimal source; instructions are authored test text."""
    rows = []
    for index, profiles in enumerate(
        [
            [cis.PROFILES[1]],
            [cis.PROFILES[1]],
            [cis.PROFILES[2]],
            ["Level 1 - Domain Controller"],
            ["Next Generation Windows Security"],
        ],
        1,
    ):
        rows.append(
            dict(
                rule_id=f"1.1.{index}",
                title=f"Test policy {index}",
                profiles=profiles,
                assessment="Automated",
                sections=dict(
                    Description=f"Independent description {index}",
                    Audit=f"Read the observed policy {index} and compare it.",
                    Remediation=f"Configure the approved test policy {index}.",
                ),
            )
        )
    return dict(
        benchmark=f"CIS Microsoft Windows Server {year} Benchmark",
        version="5.1.0",
        pdf_sha256="a" * 64,
        source_recommendations=len(rows),
        rules=rows,
    )


def report_data(source, level=1, host="fixture"):
    rows = [
        r
        for r in source["rules"]
        if set(r["profiles"])
        & {
            cis.PROFILES[1],
            cis.PROFILES[level],
        }
    ]
    results = []
    for index, rule in enumerate(rows):
        status = ["PASS", "AUDITED", "MANUAL"][index]
        results.append(
            dict(
                rule_id=rule["rule_id"],
                title=rule["title"],
                category="test_policy",
                status=status,
                configuration_status="PASS" if index < 2 else "UNASSESSED",
                scored=status == "PASS",
                benchmark_version=source["version"],
                publisher_profile=cis.PROFILES[level],
                current_value=[dict(value=index)],
                expected_value={"minimum": 24},
                assessment_scope=(
                    "effective_host_policy"
                    if status == "PASS"
                    else "configured_machine_registry"
                ),
                scope_note=(
                    "Effective domain policy was not established "
                    "by this observation."
                ),
                manual_remediation=index > 0,
            )
        )
    return dict(
        report_metadata=dict(
            benchmark_name=source["benchmark"],
            benchmark_version=source["version"],
            source_pdf_sha256=source["pdf_sha256"],
            profile=cis.PROFILES[level],
            target_host=host,
            execution_start="2026-12-20T10:00:00+02:00",
            execution_id="1797753600",
            assessment_scope="effective_host_policy",
            domain_account_policy_verified=False,
            execution_mode="audit",
            check_mode=False,
            target_system="Microsoft Windows Server",
            target_build=cis.BUILDS[source["benchmark"].split()[4]],
        ),
        coverage=dict(
            source_recommendations=len(source["rules"]),
            profile_recommendations=len(rows),
            selected_recommendations=len(rows),
            complete_profile_selected=True,
            member_server=True,
        ),
        compliance_summary=dict(
            total_controls=len(rows), passed_controls=1, failed_controls=0
        ),
        control_results=results,
    )


def module_for(tmp_path, level=1, year="2022", **params):
    source = source_data(year)
    report = report_data(source, level)
    values = {
        key: spec.get("default") for key, spec in cis.ARGUMENT_SPEC.items()
    }
    values.update(
        results_files=[write(tmp_path / "host.json", report)],
        rules_metadata_files=[write(tmp_path / "metadata.json", source)],
        output_file=str(tmp_path / "cff.json"),
    )
    values.update(params)
    module = MagicMock(params=values, check_mode=False)
    module.fail_json.side_effect = ModuleExit
    module.exit_json.side_effect = ModuleExit
    return module


def execute(module, failed=False):
    with pytest.raises(ModuleExit):
        cis.run_normalize(module)
    if failed:
        module.exit_json.assert_not_called()
        return module.fail_json.call_args.kwargs["msg"]
    module.fail_json.assert_not_called()
    return module.exit_json.call_args.kwargs


def mutate(path, fn):
    value = json.loads(Path(path).read_text())
    fn(value)
    write(Path(path), value)


@pytest.mark.parametrize("year", ["2019", "2022", "2025"])
@pytest.mark.parametrize("level", [1, 2])
@pytest.mark.parametrize("post_format", ["json", "ndjson"])
def test_source_bound_cff_and_ingestion_contract(
    tmp_path, year, level, post_format
):
    module = module_for(
        tmp_path,
        year=year,
        level=level,
        cis_level=level,
        compose_post_body=True,
        scan_id="scan",
        ingest_token="private-test-token",
        finalize=True,
        post_body_format=post_format,
    )
    result = execute(module)
    report = json.loads(Path(result["output_file"]).read_text())
    schema = Path(__file__).parent / "fixtures/cff-v1.schema.json"
    jsonschema.validate(
        report,
        json.loads(schema.read_text()),
        format_checker=jsonschema.FormatChecker(),
    )
    assert report["summary"] == dict(
        total=level + 1,
        **{
            "pass": 1,
            "fail": 0,
            "error": 0,
            "not_applicable": 0,
            "not_checked": level,
        },
    )
    metadata = report["scan_metadata"]
    assert metadata["framework"] == "CIS_BENCHMARK"
    assert metadata["certification"] == {
        "status": "uncertified",
        "authority": "",
    }
    assert metadata["profile_id"] == f"cis_windows_{year}_l{level}_v5.1.0"
    assert metadata["scanner"]["name"] == "custom"
    assert (
        metadata["scanner"]["product"]
        == "infra.windows_ops.windows_manage_cis"
    )
    assert metadata["timestamp"] == "2026-12-20T08:00:00+00:00"
    assert metadata["source_reports"][0]["cis_level"] == level
    findings = report["findings"]
    assert findings[1]["status"] == "not_checked"
    assert findings[1]["evidence"]["configuration_status"] == "PASS"
    assert not findings[1]["scored"]
    for index, finding in enumerate(findings, 1):
        assert finding["rule_id"] == finding["cis_id"] == f"1.1.{index}"
        assert finding["cis_level"] == level
        assert finding["recommendation_level"] == (2 if index == 3 else 1)
        assert finding["benchmark_version"] == "5.1.0"
        assert (
            finding["check_text"]
            == f"Read the observed policy {index} and compare it."
        )
        assert (
            finding["fix_text"]
            == f"Configure the approved test policy {index}."
        )
        assert json.loads(finding["evidence"]["actual_value"]) == [
            {"value": index - 1}
        ]
        assert json.loads(finding["evidence"]["expected_value"]) == {
            "minimum": 24
        }
    output = Path(result["output_file"])
    post = Path(result["post_file"])
    for path in (output, post):
        assert path.stat().st_mode & 0o777 == 0o600
    if post_format == "ndjson":
        lines = [
            json.loads(line) for line in post.read_text().splitlines()
        ]
        assert lines[0]["_meta"] and lines[0]["finalize"]
        assert lines[0]["ingestToken"] == "private-test-token"
        assert lines[1:] == findings
    else:
        assert json.loads(post.read_text()) == dict(
            scanId="scan",
            ingestToken="private-test-token",
            findings=findings,
            finalize=True,
        )
    assert "private-test-token" not in json.dumps(result)
    assert not execute(module)["changed"]


@pytest.mark.parametrize("status,normalized", list(cis.STATUSES.items()))
def test_status_and_scored_state_are_not_inferred_from_configuration(
    tmp_path, status, normalized
):
    module = module_for(tmp_path)

    def change(report):
        row = report["control_results"][0]
        row.update(
            status=status,
            scored=status in {"PASS", "FAIL"},
            configuration_status=status,
        )
        report["compliance_summary"].update(
            passed_controls=int(status == "PASS"),
            failed_controls=int(status == "FAIL"),
        )

    mutate(module.params["results_files"][0], change)
    execute(module)
    assert (
        json.loads(Path(module.params["output_file"]).read_text())[
            "findings"
        ][0]["status"]
        == normalized
    )


@pytest.mark.parametrize("check", [True, False])
def test_partial_profile_remains_explicit(tmp_path, check):
    module = module_for(tmp_path)

    def change(report):
        report["control_results"].pop()
        report["coverage"].update(
            selected_recommendations=1, complete_profile_selected=False
        )
        report["compliance_summary"]["total_controls"] = 1

    mutate(module.params["results_files"][0], change)
    module.check_mode = check
    assert execute(module)["changed"]
    assert Path(module.params["output_file"]).exists() is not check
    if not check:
        normalized = json.loads(
            Path(module.params["output_file"]).read_text()
        )
        assert not normalized["scan_metadata"]["source_reports"][0][
            "coverage"
        ]["complete_profile_selected"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("benchmark_name", "Other benchmark"),
        ("benchmark_version", "5.2.0"),
        ("source_pdf_sha256", "b" * 64),
        ("source_pdf_sha256", "invalid"),
        ("profile", "Level 1 - Domain Controller"),
        ("target_host", ""),
        ("execution_start", "invalid"),
        ("execution_start", "2026-12-20T00:00:00"),
        ("assessment_scope", "unknown"),
        ("assessment_scope", "standalone_configuration_only"),
        ("execution_id", None),
    ],
)
def test_wrong_report_identity_or_context_cannot_publish(
    tmp_path, field, value
):
    module = module_for(
        tmp_path, compose_post_body=True, scan_id="scan", finalize=True
    )
    mutate(
        module.params["results_files"][0],
        lambda r: r["report_metadata"].update({field: value}),
    )
    assert execute(module, failed=True).startswith(
        "CIS normalization failed:"
    )
    assert not Path(module.params["output_file"]).exists()
    assert not Path(module.params["output_file"] + ".ndjson").exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("rule_id", "9.9"),
        ("rule_id", "1.1.3"),
        ("rule_id", "1.1.4"),
        ("title", "Different source"),
        ("status", "BOGUS"),
        ("status", None),
        ("scored", False),
        ("scored", "true"),
        ("scored", 1),
        ("benchmark_version", "old"),
        ("publisher_profile", cis.PROFILES[2]),
        ("configuration_status", "FAIL"),
    ],
)
def test_contradictory_rules_fail_before_publication(
    tmp_path, field, value
):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r["control_results"][0].update({field: value}),
    )
    execute(module, failed=True)
    assert not Path(module.params["output_file"]).exists()


@pytest.mark.parametrize(
    "field", ["current_value", "expected_value", "title", "scored"]
)
def test_missing_evidence_is_not_a_pass(tmp_path, field):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r["control_results"][0].pop(field),
    )
    execute(module, failed=True)


@pytest.mark.parametrize(
    "section,key,value",
    [
        ("coverage", "selected_recommendations", 1),
        ("coverage", "profile_recommendations", 1),
        ("coverage", "source_recommendations", 1),
        ("coverage", "member_server", "true"),
        ("coverage", "complete_profile_selected", False),
        ("compliance_summary", "total_controls", 0),
        ("compliance_summary", "passed_controls", 2),
        ("compliance_summary", "failed_controls", 1),
        ("compliance_summary", "total_controls", True),
    ],
)
def test_truncated_or_falsely_counted_reports_fail(
    tmp_path, section, key, value
):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r[section].update({key: value}),
    )
    execute(module, failed=True)


@pytest.mark.parametrize("value", [[], None, {}, [None]])
def test_empty_or_wrong_result_shape(tmp_path, value):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r.update(control_results=value),
    )
    execute(module, failed=True)


def test_duplicate_result_rule(tmp_path):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r["control_results"].append(r["control_results"][0]),
    )
    assert "unique" in execute(module, failed=True)


@pytest.mark.parametrize(
    "bad",
    [
        '{"x":1,"x":2}',
        '{"x":NaN}',
        '{"x":Infinity}',
        "[1]",
        "null",
        "",
        "{broken",
        b"\xff\xfe",
        '{"nested":{"x":1,"x":2}}',
    ],
)
def test_corrupt_input_fails_without_disclosing_contents(tmp_path, bad):
    module = module_for(tmp_path)
    Path(module.params["results_files"][0]).write_bytes(
        bad if isinstance(bad, bytes) else bad.encode()
    )
    message = execute(module, failed=True)
    assert "CIS normalization failed:" in message
    assert not Path(module.params["output_file"]).exists()


def test_bom_and_size_bound(tmp_path, monkeypatch):
    module = module_for(tmp_path)
    path = Path(module.params["results_files"][0])
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert execute(module)["changed"]
    monkeypatch.setattr(cis, "MAX_JSON_BYTES", 10)
    module.exit_json.reset_mock()
    assert "32 MiB" in execute(module, failed=True)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda s: s.update(rules=[]),
        lambda s: s.update(rules=[None]),
        lambda s: s["rules"].append(s["rules"][0]),
        lambda s: s["rules"][0].update(rule_id="invalid"),
        lambda s: s["rules"][0].update(profiles=[]),
        lambda s: s["rules"][0].update(profiles=[None]),
        lambda s: s["rules"][0].update(sections={"Audit": ""}),
        lambda s: s["rules"][0].update(sections=None),
        lambda s: s.update(source_recommendations=4),
        lambda s: s.update(version="invalid"),
    ],
)
def test_malformed_or_incomplete_source_metadata(tmp_path, mutation):
    module = module_for(tmp_path)
    mutate(module.params["rules_metadata_files"][0], mutation)
    execute(module, failed=True)


@pytest.mark.parametrize(
    "field", ["results_files", "rules_metadata_files"]
)
@pytest.mark.parametrize("bad", ["empty", "duplicate", "missing"])
def test_required_inputs_are_unique_and_present(tmp_path, field, bad):
    module = module_for(tmp_path)
    if bad == "empty":
        module.params[field] = []
    elif bad == "duplicate":
        module.params[field] *= 2
    else:
        module.params[field].append(str(tmp_path / "missing.json"))
    execute(module, failed=True)


def test_duplicate_metadata_identity(tmp_path):
    module = module_for(tmp_path)
    other = tmp_path / "other.json"
    other.write_text(
        Path(module.params["rules_metadata_files"][0]).read_text()
    )
    module.params["rules_metadata_files"].append(str(other))
    assert "Duplicate benchmark" in execute(module, failed=True)


@pytest.mark.parametrize(
    "field", ["results_files", "rules_metadata_files"]
)
def test_output_cannot_overwrite_either_kind_of_input(tmp_path, field):
    module = module_for(tmp_path)
    path = Path(module.params[field][0])
    before = path.read_bytes()
    module.params["output_file"] = str(path)
    assert "must not overwrite" in execute(module, failed=True)
    assert path.read_bytes() == before


def test_all_hosts_validate_before_any_output_and_distinct_casefold_identity(
    tmp_path,
):
    module = module_for(tmp_path)
    other = copy.deepcopy(
        json.loads(Path(module.params["results_files"][0]).read_text())
    )
    other["report_metadata"]["target_host"] = "FIXTURE"
    module.params["results_files"].append(
        write(tmp_path / "other.json", other)
    )
    assert "distinct host" in execute(module, failed=True)
    assert not Path(module.params["output_file"]).exists()


@pytest.mark.parametrize(
    "expected,message", [(2, "cis_level"), (None, "mix CIS levels")]
)
def test_level_is_never_silently_relabeled(tmp_path, expected, message):
    module = module_for(tmp_path, cis_level=expected)
    if expected is None:
        source = source_data()
        report = report_data(source, 2, host="second")
        module.params["results_files"].append(
            write(tmp_path / "second.json", report)
        )
    assert message in execute(module, failed=True)


def test_multiple_hosts_preserve_identity_and_evidence(tmp_path):
    module = module_for(tmp_path)
    other = report_data(source_data(), host="second")
    module.params["results_files"].append(
        write(tmp_path / "other.json", other)
    )
    result = execute(module)
    assert result["hosts_processed"] == 2
    report = json.loads(Path(result["output_file"]).read_text())
    assert report["scan_metadata"]["hosts"] == ["fixture", "second"]
    assert [r["host"] for r in report["findings"]] == [
        "fixture",
        "fixture",
        "second",
        "second",
    ]


@pytest.mark.parametrize(
    "key,value,expected",
    [
        ("target_host", "different", "contradicts report identity"),
        ("compose_post_body", True, "requires scan_id"),
    ],
)
def test_invalid_options(tmp_path, key, value, expected):
    module = module_for(tmp_path, **{key: value})
    assert expected in execute(module, failed=True)


@pytest.mark.parametrize("existing", [True, False])
def test_check_mode_predicts_changes_without_writing(tmp_path, existing):
    module = module_for(
        tmp_path,
        compose_post_body=True,
        scan_id="scan",
        ingest_token="secret",
    )
    if existing:
        execute(module)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    module.check_mode = True
    assert execute(module)["changed"] is not existing
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_check_mode_rejects_regular_file_output_parent(tmp_path):
    module = module_for(tmp_path)
    blocker = tmp_path / "parent"
    blocker.write_text("not a directory")
    module.params["output_file"] = str(blocker / "output.json")
    module.check_mode = True

    message = execute(module, failed=True)

    assert "Output parent path must be a directory" in message
    assert blocker.read_text() == "not a directory"


def test_missing_output_parent_is_created_only_outside_check_mode(tmp_path):
    module = module_for(tmp_path)
    output_parent = tmp_path / "nested"
    module.params["output_file"] = str(output_parent / "output.json")

    module.check_mode = True
    assert execute(module)["changed"]
    assert not output_parent.exists()

    module.check_mode = False
    assert execute(module)["changed"]
    assert output_parent.is_dir()


def test_public_module_wires_shared_contract():
    module = MagicMock()
    with ExitStack() as stack:
        construct = stack.enter_context(
            patch.object(
                normalize_cis,
                "AnsibleModule",
                return_value=module,
            )
        )
        run = stack.enter_context(patch.object(cis, "run_normalize"))
        normalize_cis.main()
    construct.assert_called_once_with(
        argument_spec=cis.ARGUMENT_SPEC, supports_check_mode=True
    )
    run.assert_called_once_with(module)
    assert cis.ARGUMENT_SPEC["ingest_token"]["no_log"]
    assert not {"framework", "scanner_name", "certification_status"} & set(
        cis.ARGUMENT_SPEC
    )


def test_standalone_cannot_forge_a_scored_pass(tmp_path):
    module = module_for(tmp_path)

    def change(report):
        report["report_metadata"]["assessment_scope"] = (
            "standalone_configuration_only"
        )
        report["coverage"]["member_server"] = False

    mutate(module.params["results_files"][0], change)
    assert "Standalone observations" in execute(module, failed=True)


def test_standalone_control_scope_cannot_be_scored(tmp_path):
    module = module_for(tmp_path)

    def change(report):
        report["control_results"][0]["assessment_scope"] = (
            "standalone_configuration_only"
        )

    mutate(module.params["results_files"][0], change)
    assert "Standalone control observations" in execute(module, failed=True)


@pytest.mark.parametrize(
    "year,wrong_build",
    [
        ("2019", "20348"),
        ("2022", "17763"),
        ("2025", "20348"),
    ],
)
def test_wrong_target_build_for_benchmark(tmp_path, year, wrong_build):
    module = module_for(tmp_path, year=year)

    def change(report):
        report["report_metadata"]["target_build"] = wrong_build

    mutate(module.params["results_files"][0], change)
    assert "Target build" in execute(module, failed=True)


def test_failure_returns_without_attempting_success_exit(tmp_path):
    module = module_for(tmp_path, results_files=[])
    module.fail_json.side_effect = None
    cis.run_normalize(module)
    module.fail_json.assert_called_once()
    module.exit_json.assert_not_called()
    assert not Path(module.params["output_file"]).exists()


def test_multi_os_reports_retain_each_source_identity(tmp_path):
    module = module_for(tmp_path, year="2019")
    source = source_data("2025")
    source["version"] = "2.1.1"
    source["pdf_sha256"] = "b" * 64
    module.params["rules_metadata_files"].append(
        write(tmp_path / "2025-source.json", source)
    )
    module.params["results_files"].append(
        write(tmp_path / "2025.json", report_data(source, host="second"))
    )
    execute(module)
    report = json.loads(Path(module.params["output_file"]).read_text())
    assert report["scan_metadata"]["profile_id"] == "cis_windows_l1"
    assert [
        s["benchmark_version"]
        for s in report["scan_metadata"]["source_reports"]
    ] == [
        "5.1.0",
        "2.1.1",
    ]
    assert [f["benchmark_version"] for f in report["findings"]] == [
        "5.1.0",
        "5.1.0",
        "2.1.1",
        "2.1.1",
    ]


def test_failed_last_host_preserves_existing_outputs(tmp_path):
    module = module_for(tmp_path, compose_post_body=True, scan_id="scan")
    execute(module)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    module.params["results_files"].append(
        write(tmp_path / "bad.json", {"incomplete": True})
    )
    module.exit_json.reset_mock()
    execute(module, failed=True)
    for name, content in before.items():
        assert (tmp_path / name).read_bytes() == content


def test_private_output_repair_and_symlink_rejection(tmp_path):
    module = module_for(tmp_path)
    execute(module)
    output = Path(module.params["output_file"])
    output.chmod(0o644)
    module.check_mode = True
    assert execute(module)["changed"]
    assert output.stat().st_mode & 0o777 == 0o644
    module.check_mode = False
    assert execute(module)["changed"]
    assert output.stat().st_mode & 0o777 == 0o600
    output.unlink()
    (tmp_path / "unrelated.txt").write_text("Preserve this file")
    output.symlink_to(tmp_path / "unrelated.txt")
    module.exit_json.reset_mock()
    assert "not symlinks" in execute(module, failed=True)


@pytest.mark.parametrize(
    "field,value",
    [
        ("category", None),
        ("scope_note", {}),
        ("manual_remediation", "false"),
        ("domain_account_policy_verified", 1),
    ],
)
def test_invalid_evidence_types_cannot_produce_invalid_cff(
    tmp_path,
    field,
    value,
):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r["control_results"][0].update({field: value}),
    )
    execute(module, failed=True)


@pytest.fixture(scope="module")
def native_receipts(tmp_path_factory):
    """Prepare anonymized production receipts using the integration helper."""
    import subprocess
    import sys

    root = Path(__file__).parents[4]
    output = tmp_path_factory.mktemp("cis-native")
    subprocess.run(
        [
            sys.executable,
            str(
                root
                / "tests/integration/targets"
                / "windows_ops_test_normalize_cis/files/prepare.py"
            ),
            str(root),
            str(output),
        ],
        check=True,
    )
    return output


@pytest.mark.parametrize("year", ["2019", "2022", "2025"])
@pytest.mark.parametrize("level", [1, 2])
def test_real_role_receipts_preserve_standalone_limits(
    tmp_path,
    native_receipts,
    year,
    level,
):
    module = module_for(
        tmp_path,
        results_files=[str(native_receipts / f"{year}-l{level}.json")],
        rules_metadata_files=[
            str(native_receipts / f"{year}-metadata.json")
        ],
        cis_level=level,
        target_host=f"fixture_ws{year}",
    )
    result = execute(module)
    assert result["summary"] == {
        "total": level + 1,
        "pass": 0,
        "fail": 0,
        "error": 0,
        "not_applicable": 0,
        "not_checked": level + 1,
    }
    report = json.loads(Path(result["output_file"]).read_text())
    assert not report["scan_metadata"]["source_reports"][0]["coverage"][
        "complete_profile_selected"
    ]
    for finding in report["findings"]:
        assert not finding["scored"]
        assert finding["evidence"]["source_status"] in {
            "AUDITED",
            "MANUAL",
        }
        assert finding["check_text"].startswith("Test-only instruction:")
        assert finding["fix_text"].startswith("Test-only instruction:")
    if level == 2:
        extra = next(
            f for f in report["findings"] if f["rule_id"] == "2.3.7.1"
        )
        assert extra["recommendation_level"] == 2
        assert extra["evidence"]["configuration_status"] == "PASS"


def test_atomic_failure_preserves_old_report_and_removes_owned_temporary(
    tmp_path,
):
    from ansible_collections.infra.windows_ops.plugins.module_utils import (
        cff,
    )

    module = module_for(tmp_path)
    execute(module)
    output = Path(module.params["output_file"])
    original = output.read_bytes()
    module.params["scan_id"] = "new-scan"
    module.exit_json.reset_mock()
    with patch.object(
        cff.os, "replace", side_effect=OSError("disk failure")
    ):
        assert "disk failure" in execute(module, failed=True)
    assert output.read_bytes() == original
    assert not list(tmp_path.glob(".cff-*"))


def test_all_output_paths_preflight_before_replacing_existing_report(
    tmp_path,
):
    module = module_for(tmp_path)
    execute(module)
    output = Path(module.params["output_file"])
    original = output.read_bytes()
    Path(str(output) + ".ndjson").mkdir()
    module.params.update(compose_post_body=True, scan_id="new-scan")
    module.exit_json.reset_mock()
    assert "regular files" in execute(module, failed=True)
    assert output.read_bytes() == original


@pytest.mark.parametrize("extension", ["yml", "yaml"])
def test_yaml_source_metadata_has_the_same_contract(tmp_path, extension):
    import yaml

    module = module_for(tmp_path)
    path = tmp_path / f"metadata.{extension}"
    path.write_text(yaml.safe_dump(source_data()))
    module.params["rules_metadata_files"] = [str(path)]
    assert execute(module)["total_findings"] == 2


@pytest.mark.parametrize(
    "text",
    [
        "benchmark: first\nbenchmark: second\n",
        "anchor: &a {x: 1}\nrepeat: *a\n",
        "x: [broken",
        "[]",
        "[bad, key]: value\n",
    ],
)
def test_ambiguous_metadata_yaml_is_rejected(tmp_path, text):
    module = module_for(tmp_path)
    path = tmp_path / "metadata.yml"
    path.write_text(text)
    module.params["rules_metadata_files"] = [str(path)]
    execute(module, failed=True)
    assert not Path(module.params["output_file"]).exists()


def test_yaml_dependency_is_only_required_for_yaml_metadata(tmp_path):
    module = module_for(tmp_path)
    with patch.object(cis, "yaml", None):
        assert execute(module)["total_findings"] == 2
        module.exit_json.reset_mock()
        module.params["rules_metadata_files"] = [
            str(tmp_path / "source.yml")
        ]
        assert "requires PyYAML" in execute(module, failed=True)


def test_json_adapter_imports_without_optional_yaml_dependency():
    from importlib.util import module_from_spec, spec_from_file_location
    import sys

    spec = spec_from_file_location("cis_without_yaml", cis.__file__)
    isolated = module_from_spec(spec)
    with patch.dict(sys.modules, {"yaml": None}):
        spec.loader.exec_module(isolated)
    assert isolated.yaml is None
    with pytest.raises(ValueError, match="requires PyYAML"):
        isolated._load_metadata_file("source.yml")


def test_one_expected_host_cannot_relabel_multiple_reports(tmp_path):
    module = module_for(tmp_path, target_host="fixture")
    module.params["results_files"].append(
        write(
            tmp_path / "other.json",
            report_data(source_data(), host="other"),
        )
    )
    assert "requires exactly one result" in execute(module, failed=True)
    assert not Path(module.params["output_file"]).exists()


def test_classic_controller_count_strings_are_validated_then_normalized(
    tmp_path,
):
    module = module_for(tmp_path)

    def classic(report):
        for section, keys in {
            "coverage": [
                "source_recommendations",
                "profile_recommendations",
                "selected_recommendations",
            ],
            "compliance_summary": [
                "total_controls",
                "passed_controls",
                "failed_controls",
            ],
        }.items():
            for key in keys:
                report[section][key] = str(report[section][key])

    mutate(module.params["results_files"][0], classic)
    assert execute(module)["summary"]["total"] == 2
    report = json.loads(Path(module.params["output_file"]).read_text())
    coverage = report["scan_metadata"]["source_reports"][0]["coverage"]
    assert coverage["source_recommendations"] == 5
    assert coverage["profile_recommendations"] == 2
    assert coverage["selected_recommendations"] == 2


@pytest.mark.parametrize(
    "value",
    [
        "02",
        "2.0",
        " 2",
        "+2",
        "2e0",
        "2\n",
        "True",
        "",
        "3",
    ],
)
def test_count_string_coercion_cannot_accept_malformed_or_wrong_values(
    tmp_path,
    value,
):
    module = module_for(tmp_path)
    mutate(
        module.params["results_files"][0],
        lambda r: r["coverage"].update(selected_recommendations=value),
    )
    execute(module, failed=True)


def test_native_fixture_integrity_does_not_follow_edited_observations(
    tmp_path,
):
    import shutil
    import subprocess
    import sys

    root = Path(__file__).parents[4]
    source = (
        root
        / "tests/integration/targets/windows_ops_test_normalize_cis/files"
    )
    copied = tmp_path / "fixtures"
    shutil.copytree(source, copied)
    receipt = copied / "cis/2019-l1.json"
    receipt.write_bytes(receipt.read_bytes() + b"\n")
    output = tmp_path / "output"
    output.mkdir()
    result = subprocess.run(
        [
            sys.executable,
            str(copied / "prepare.py"),
            str(root),
            str(output),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "capture hash mismatch" in result.stderr
