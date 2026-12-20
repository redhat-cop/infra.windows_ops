"""Regression tests for the public normalizer and its shared CFF helper."""

from contextlib import ExitStack
import builtins
import json
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import pytest
import jsonschema

from ansible_collections.infra.windows_ops.plugins.module_utils import (
    normalize_common as normalize,
)
from ansible_collections.infra.windows_ops.plugins.modules import (
    normalize_xccdf,
)


NS = "{http://checklists.nist.gov/xccdf/1.2}"
ROOT = Path(__file__).parents[4]


class ModuleExit(Exception):
    """Emulate Ansible's non-returning exit methods."""


def document(tmp_path, statuses=("pass", "fail"), native=False, name="host"):
    """Build independent scanner output with current and legacy DISA IDs."""
    root = ET.Element(NS + "Benchmark", id="benchmark")
    test = ET.SubElement(
        root, NS + "TestResult", {"end-time": "2026-12-17T12:00:00Z"}
    )
    ET.SubElement(test, NS + "target").text = name
    for index, status in enumerate(statuses):
        identity = f"r_{index}"
        parent = root
        if native:
            identity = f"xccdf_mil.disa.stig_rule_SV-{254246 + index}r123_rule"
            parent = ET.SubElement(
                root,
                NS + "Group",
                id=f"xccdf_mil.disa.stig_group_V-{254246 + index}",
            )
        rule = ET.SubElement(parent, NS + "Rule", id=identity, severity="high")
        ET.SubElement(rule, NS + "title").text = f"Rule {index}"
        ET.SubElement(
            rule, NS + "description"
        ).text = "<VulnDiscussion>Full rationale</VulnDiscussion>"
        ET.SubElement(rule, NS + "fixtext").text = "fix " * 200
        ET.SubElement(rule, NS + "ident").text = "SV-103067"
        ET.SubElement(rule, NS + "ident").text = "CCI-000366"
        row = ET.SubElement(test, NS + "rule-result", idref=identity)
        ET.SubElement(row, NS + "result").text = status
    path = tmp_path / f"xccdf-results-{name}.xml"
    ET.ElementTree(root).write(path, encoding="utf-8")
    return path


def module_for(tmp_path, sources=None, **params):
    values = {
        key: spec.get("default")
        for key, spec in normalize.ARGUMENT_SPEC.items()
    }
    values.update(
        results_files=[str(x) for x in (sources or [])],
        output_file=str(tmp_path / "report.json"),
    )
    values.update(params)
    module = MagicMock(params=values, check_mode=False)
    module.fail_json.side_effect = ModuleExit
    module.exit_json.side_effect = ModuleExit
    return module


def execute(module, failed=False):
    with pytest.raises(ModuleExit):
        normalize.run_normalize(module)
    if failed:
        module.exit_json.assert_not_called()
        return module.fail_json.call_args.kwargs["msg"]
    module.fail_json.assert_not_called()
    return module.exit_json.call_args.kwargs


@pytest.mark.parametrize("status,expected", list(normalize.STATUS_MAP.items()))
def test_every_selected_status_is_preserved(tmp_path, status, expected):
    source = document(tmp_path, [status])
    _host, findings = normalize.parse_xccdf_results(source)
    assert len(findings) == 1
    assert findings[0]["status"] == expected
    assert findings[0]["evidence"]["actual_value"] == status


def test_only_unselected_rows_are_omitted(tmp_path):
    source = document(tmp_path, ["pass", "notselected", "notchecked"])
    _host, findings = normalize.parse_xccdf_results(source)
    assert [f["status"] for f in findings] == ["pass", "not_checked"]
    assert normalize.SKIP_STATUSES == {"notselected"}


@pytest.mark.parametrize("native", [True, False])
def test_current_identifiers_and_full_instructions(tmp_path, native):
    source = document(tmp_path, native=native)
    host, findings = normalize.parse_xccdf_results(source, "DISA_STIG", "scc")
    assert host == "host"
    for index, finding in enumerate(findings):
        current = f"V-{254246 + index}" if native else ""
        assert finding["stig_id"] == current
        assert finding["rule_id"] == (current if native else f"r_{index}")
        assert finding["cci_id"] == "CCI-000366"
        assert finding["scanner"] == "scc"
        assert finding["severity"] == "high"
        assert finding["description"] == "Full rationale"
        assert len(finding["fix_text"]) > 500
        assert finding["evidence"]["scanner_rule_id"] != current
        assert finding["aap_impact"] == "unknown"


@pytest.mark.parametrize("namespace", ["1.1", "1.2"])
def test_namespace_and_ssg_remediation_tag(tmp_path, namespace):
    source = document(tmp_path, ["pass"])
    source.write_text(
        source.read_text()
        .replace("xccdf/1.2", "xccdf/" + namespace)
        .replace("r_0", "xccdf_org.ssgproject.content_rule_test")
    )
    assert normalize.parse_xccdf_results(source)[1][0]["rule_id"] == "test"


def test_cis_and_cce_are_separate_from_stig_identity(tmp_path):
    source = document(tmp_path, ["pass"])
    root = ET.parse(source).getroot()
    rule = root.find(NS + "Rule")
    ET.SubElement(
        rule, NS + "reference", href="https://cisecurity.org"
    ).text = "1.1"
    ET.SubElement(rule, NS + "ident").text = "CCE-1234-5"
    ET.ElementTree(root).write(source)
    finding = normalize.parse_xccdf_results(source, "CIS")[1][0]
    assert finding["cis_id"] == "1.1"
    assert finding["cce_id"] == "CCE-1234-5"
    assert finding["stig_id"] == ""


@pytest.mark.parametrize(
    "name,host",
    [
        ("xccdf-results-host.xml", "host"),
        ("xccdf-results-host-prod__21.xml", "host-prod"),
        ("other.xml", "other.xml"),
    ],
)
def test_filename_fallback(name, host):
    assert normalize.extract_host_from_filename("/tmp/" + name) == host


@pytest.mark.parametrize(
    "mutation,message",
    [
        ("source", "exactly one XCCDF TestResult"),
        ("multiple", "exactly one XCCDF TestResult"),
        ("no_rows", "no selected"),
        ("notselected", "no selected"),
        ("duplicate", "unique and defined"),
        ("foreign", "unique and defined"),
        ("bad_status", "unsupported status"),
        ("no_status", "unsupported status"),
        ("namespace", "exactly one XCCDF Benchmark"),
        ("bad_time", "Invalid isoformat"),
        ("duplicate_rule", "named and unique"),
        ("conflict", "IDs disagree"),
    ],
)
def test_invalid_receipts_cannot_become_empty_success(
    tmp_path, mutation, message
):
    source = document(tmp_path, ["pass"], native=True)
    tree = ET.parse(source)
    root = tree.getroot()
    test = root.find(NS + "TestResult")
    row = test.find(NS + "rule-result")
    if mutation == "source":
        root.remove(test)
    elif mutation == "multiple":
        root.append(ET.fromstring(ET.tostring(test)))
    elif mutation == "no_rows":
        test.remove(row)
    elif mutation == "duplicate":
        test.append(ET.fromstring(ET.tostring(row)))
    elif mutation == "foreign":
        row.set("idref", "foreign")
    elif mutation == "bad_status":
        row.find(NS + "result").text = "invalid"
    elif mutation == "no_status":
        row.remove(row.find(NS + "result"))
    elif mutation == "notselected":
        row.find(NS + "result").text = "notselected"
    elif mutation == "namespace":
        root.tag = "Benchmark"
    elif mutation == "bad_time":
        test.set("end-time", "invalid")
    elif mutation == "duplicate_rule":
        root.append(root.find(".//" + NS + "Rule"))
    elif mutation == "conflict":
        root.find(NS + "Group").set("id", "xccdf_mil.disa.stig_group_V-1")
    tree.write(source)
    module = module_for(
        tmp_path,
        [source],
        compose_post_body=True,
        scan_id="scan",
        finalize=True,
    )
    assert message in execute(module, failed=True)
    assert not (tmp_path / "report.json").exists()
    assert not (tmp_path / "report.json.ndjson").exists()


@pytest.mark.parametrize("bad", ["missing", "malformed", "unreadable"])
def test_any_bad_input_fails_before_publishing_or_finalizing(tmp_path, bad):
    good = document(tmp_path)
    other = tmp_path / "bad.xml"
    if bad == "malformed":
        other.write_text("<broken")
    elif bad == "unreadable":
        other.mkdir()
    module = module_for(
        tmp_path,
        [good, other],
        compose_post_body=True,
        scan_id="scan",
        finalize=True,
    )
    assert "normalization failed" in execute(module, failed=True)
    assert not (tmp_path / "report.json").exists()
    assert not (tmp_path / "report.json.ndjson").exists()


@pytest.mark.parametrize(
    "option,value,message",
    [
        ("results_files", [], "nonempty"),
        ("target_host", "alias", "exactly one"),
        ("scan_id", "", "requires scan_id"),
    ],
)
def test_invalid_contract_fails_without_output(
    tmp_path, option, value, message
):
    sources = [document(tmp_path), document(tmp_path, name="other")]
    module = module_for(
        tmp_path, sources, compose_post_body=True, scan_id="scan"
    )
    module.params[option] = value
    assert message in execute(module, failed=True)
    assert not (tmp_path / "report.json").exists()


def test_duplicate_sources_and_hosts_fail(tmp_path):
    source = document(tmp_path)
    module = module_for(tmp_path, [source, source])
    assert "unique" in execute(module, failed=True)
    other = tmp_path / "duplicate.xml"
    other.write_bytes(source.read_bytes())
    module = module_for(tmp_path, [source, other])
    assert "distinct host" in execute(module, failed=True)


@pytest.mark.parametrize("post_format", ["ndjson", "json"])
def test_cff_schema_private_output_and_idempotency(tmp_path, post_format):
    statuses = [
        "pass",
        "fail",
        "error",
        "notchecked",
        "notapplicable",
        "informational",
        "unknown",
        "fixed",
        "notselected",
    ]
    source = document(tmp_path, statuses, native=True)
    module = module_for(
        tmp_path,
        [source],
        scanner_name="scc",
        scanner_version="5.16",
        target_host="inventory-alias",
        profile_id="stig_windows_2022",
        profile_name="STIG",
        compose_post_body=True,
        scan_id="scan-1",
        ingest_token="test-only-token",
        finalize=True,
        post_body_format=post_format,
    )
    result = execute(module)
    assert result["changed"] and result["hosts_processed"] == 1
    assert result["summary"] == {
        "pass": 2,
        "fail": 1,
        "error": 2,
        "not_checked": 2,
        "not_applicable": 1,
        "total": 8,
    }
    report = json.loads((tmp_path / "report.json").read_text())
    schema = json.loads(
        (Path(__file__).parent / "fixtures" / "cff-v1.schema.json").read_text()
    )
    jsonschema.Draft7Validator(
        schema, format_checker=jsonschema.FormatChecker()
    ).validate(report)
    assert report["version"] == "1.0.0"
    metadata = report["scan_metadata"]
    assert metadata["scan_id"] == "scan-1"
    assert metadata["profile_id"] == "stig_windows_2022"
    assert metadata["profile_name"] == "STIG"
    assert metadata["host"] == "inventory-alias"
    assert metadata["timestamp"] == "2026-12-17T12:00:00+00:00"
    assert metadata["scanner"] == {
        "name": "custom",
        "product": "scc",
        "version": "5.16",
        "tier": 2,
    }
    assert metadata["framework"] == "DISA_STIG"
    assert all(f["host"] == "inventory-alias" for f in report["findings"])
    post = Path(result["post_file"])
    if post_format == "ndjson":
        body = [json.loads(line) for line in post.read_text().splitlines()]
        assert len(body) == 9 and body[0]["finalize"]
        assert body[1:] == report["findings"]
        assert body[0]["ingestToken"] == "test-only-token"
    else:
        body = json.loads(post.read_text())
        assert body["findings"] == report["findings"] and body["finalize"]
    assert "test-only-token" not in (tmp_path / "report.json").read_text()
    for file in [post, tmp_path / "report.json"]:
        assert file.stat().st_mode & 0o777 == 0o600
    repeat = module_for(tmp_path, **module.params)
    assert execute(repeat)["changed"] is False
    post.chmod(0o644)
    repeat = module_for(tmp_path, **module.params)
    assert execute(repeat)["changed"] is True
    assert post.stat().st_mode & 0o777 == 0o600


def test_multi_host_report_and_stable_time_fallback(tmp_path):
    first = document(tmp_path)
    second = document(tmp_path, name="other")
    root = ET.parse(second).getroot()
    del root.find(NS + "TestResult").attrib["end-time"]
    ET.ElementTree(root).write(second)
    os.utime(second, (1700000000, 1700000000))
    module = module_for(tmp_path, [first, second])
    assert execute(module)["hosts_processed"] == 2
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["scan_metadata"]["hosts"] == ["host", "other"]
    assert report["scan_metadata"]["host"] == "multiple"
    assert report["summary"]["total"] == 4


@pytest.mark.parametrize("existing", [True, False])
def test_check_mode_predicts_without_writes_or_permission_changes(
    tmp_path, existing
):
    source = document(tmp_path)
    path = tmp_path / "absent-parent" / "report.json"
    module = module_for(
        tmp_path,
        [source],
        output_file=str(path),
        compose_post_body=True,
        scan_id="scan",
    )
    if existing:
        execute(module)
        path.chmod(0o644)
        before = path.read_bytes()
    module = module_for(tmp_path, **module.params)
    module.check_mode = True
    assert execute(module)["changed"] is True
    if existing:
        assert path.read_bytes() == before
        assert path.stat().st_mode & 0o777 == 0o644
    else:
        assert not path.parent.exists()


def test_outputs_cannot_overwrite_sources_or_follow_symlinks(tmp_path):
    source = document(tmp_path)
    module = module_for(tmp_path, [source], output_file=str(source))
    assert "overwrite" in execute(module, failed=True)
    output = tmp_path / "report.json"
    output.symlink_to(source)
    module = module_for(tmp_path, [source])
    assert "overwrite" in execute(module, failed=True)
    output.unlink()
    post = tmp_path / "report.json.ndjson"
    post.symlink_to(tmp_path / "unowned")
    module = module_for(
        tmp_path, [source], compose_post_body=True, scan_id="scan"
    )
    assert "symlinks" in execute(module, failed=True)
    assert not output.exists()
    assert not (tmp_path / "unowned").exists()


def test_failed_atomic_write_preserves_previous_file_and_cleans_temp(tmp_path):
    output = tmp_path / "report.json"
    output.write_text("old")
    module = module_for(tmp_path, [document(tmp_path)])
    with patch.object(normalize.os, "replace", side_effect=OSError("denied")):
        assert "denied" in execute(module, failed=True)
    assert output.read_text() == "old"
    assert not list(tmp_path.glob(".cff-*"))


@pytest.mark.parametrize(
    "content",
    [
        "",
        "[one]",
        "rules: wrong",
        "rules: [null]",
        "rules: [{id: one, fix_text: [bad]}]",
        "rules: [{id: one}, {id: one}]",
        "rules: [",
        "rules: [{id: one, stig_id: []}]",
        "rules: [{id: ''}]",
    ],
)
def test_explicit_invalid_metadata_is_not_silently_ignored(tmp_path, content):
    path = tmp_path / "rules.yml"
    path.write_text(content)
    with pytest.raises(ValueError):
        normalize.load_rules_metadata_map(path)


def test_reviewed_metadata_maps_current_ids_and_missing_file_fails(tmp_path):
    path = tmp_path / "rules.yml"
    path.write_text(
        "rules:\n  - id: native\n    stig_id: V-254246\n"
        "    aap_impact: safe\n    aap_impact_reason: Reviewed\n"
        "    fix_text: Reviewed procedure\n"
    )
    metadata = normalize.load_rules_metadata_map(path)
    assert metadata["native"] is metadata["V-254246"]
    module = module_for(
        tmp_path,
        [document(tmp_path, native=True)],
        rules_metadata_file=str(path),
    )
    execute(module)
    findings = json.loads((tmp_path / "report.json").read_text())["findings"]
    assert findings[0]["aap_impact"] == "safe"
    assert findings[0]["fix_text"] == "Reviewed procedure"
    assert findings[1]["aap_impact"] == "unknown"
    with pytest.raises(OSError):
        normalize.load_rules_metadata_map(tmp_path / "missing")
    with patch.object(normalize, "yaml", None), pytest.raises(ValueError):
        normalize.load_rules_metadata_map(path)
    assert normalize.load_rules_metadata_map("") == {}


def test_public_module_entrypoint_and_secret_contract(tmp_path):
    module = module_for(tmp_path, [document(tmp_path)])
    with ExitStack() as stack:
        constructor = stack.enter_context(
            patch.object(normalize_xccdf, "AnsibleModule", return_value=module)
        )
        stack.enter_context(pytest.raises(ModuleExit))
        normalize_xccdf.main()
    assert constructor.call_args.kwargs["supports_check_mode"]
    assert normalize.ARGUMENT_SPEC["ingest_token"]["no_log"]
    assert module.exit_json.call_args.kwargs["total_findings"] == 2
    assert "findings" not in module.exit_json.call_args.kwargs


def test_optional_yaml_dependency_import_and_main_entrypoint(tmp_path):
    original_import = builtins.__import__

    def without_yaml(name, *args, **kwargs):
        if name == "yaml":
            raise ImportError("Optional PyYAML is absent")
        return original_import(name, *args, **kwargs)

    spec = spec_from_file_location("without_yaml", normalize.__file__)
    loaded = module_from_spec(spec)
    with patch("builtins.__import__", side_effect=without_yaml):
        spec.loader.exec_module(loaded)
    assert loaded.yaml is None
    module = module_for(tmp_path, [document(tmp_path)])
    with patch(
        "ansible.module_utils.basic.AnsibleModule", return_value=module
    ):
        with pytest.raises(ModuleExit):
            spec = spec_from_file_location(
                "__main__", normalize_xccdf.__file__
            )
            spec.loader.exec_module(module_from_spec(spec))
    assert module.exit_json.call_args.kwargs["total_findings"] == 2


def test_invalid_metadata_id_is_a_structured_error(tmp_path):
    for content in ["rules: [{id: one, stig_id: []}]", "rules: [{id: ''}]"]:
        path = tmp_path / "metadata.yml"
        path.write_text(content)
        module = module_for(
            tmp_path, [document(tmp_path)], rules_metadata_file=str(path)
        )
        assert "identifiers must be strings" in execute(module, failed=True)


def test_unknown_namespace_and_malformed_native_id_fail(tmp_path):
    with pytest.raises(ValueError, match="XCCDF 1.1 or 1.2"):
        normalize.find_ns(ET.Element("unrelated"))
    path = document(tmp_path, ["pass"])
    path.write_text(
        path.read_text().replace("r_0", "xccdf_mil.disa.stig_rule_bad")
    )
    assert "no current vulnerability" in execute(
        module_for(tmp_path, [path]), failed=True
    )


def test_disa_reference_identity_and_timezone_normalization(tmp_path):
    path = document(tmp_path, ["pass"])
    tree = ET.parse(path)
    root = tree.getroot()
    root.find(NS + "TestResult").set("end-time", "2026-12-17T12:00:00")
    rule = root.find(NS + "Rule")
    ET.SubElement(rule, NS + "reference", href="https://disa.mil").text = "V-1"
    ET.SubElement(rule, NS + "fix", system="urn:ansible").text = "Ansible fix"
    tree.write(path)
    module = module_for(tmp_path, [path])
    execute(module)
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["scan_metadata"]["timestamp"] == "2026-12-17T12:00:00+00:00"
    assert report["findings"][0]["stig_id"] == "V-1"
    assert report["findings"][0]["fix_text"] == "Ansible fix"


def test_returning_fail_json_stub_cannot_fall_through_to_success(tmp_path):
    module = module_for(tmp_path)
    module.fail_json.side_effect = None
    normalize.run_normalize(module)
    module.fail_json.assert_called_once()
    module.exit_json.assert_not_called()


def test_output_cannot_overwrite_reviewed_rules_metadata(tmp_path):
    metadata = tmp_path / "metadata.yml"
    metadata.write_text("rules: [{id: native, fix_text: Reviewed}]\n")
    original = metadata.read_bytes()
    module = module_for(
        tmp_path, [document(tmp_path)],
        rules_metadata_file=str(metadata), output_file=str(metadata),
    )
    assert "must not overwrite" in execute(module, failed=True)
    assert metadata.read_bytes() == original
