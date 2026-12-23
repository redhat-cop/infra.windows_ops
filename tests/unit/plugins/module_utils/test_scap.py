"""Validate source provenance and reject misleading assessment receipts."""

from pathlib import Path
from zipfile import ZipFile
import hashlib
import xml.etree.ElementTree as ET

import pytest
import yaml

from ansible_collections.infra.windows_ops.plugins.module_utils import scap


ROOT = Path(__file__).resolve().parents[4]
NS = "http://checklists.nist.gov/xccdf/1.2"
PROFILE = "profile_one"


def document(
    *,
    rules=("rule_one", "rule_two"),
    rows=None,
    target="server.example.test",
    benchmark="benchmark_one",
    version="001.002",
    profile=PROFILE,
):
    root = ET.Element(f"{{{NS}}}Benchmark", id=benchmark)
    ET.SubElement(root, f"{{{NS}}}version").text = version
    ET.SubElement(root, f"{{{NS}}}title").text = "Native test benchmark"
    ET.SubElement(root, f"{{{NS}}}Profile", id=PROFILE)
    for identity in rules:
        ET.SubElement(root, f"{{{NS}}}Rule", id=identity)
    if rows is not None:
        result = ET.SubElement(root, f"{{{NS}}}TestResult")
        if profile is not None:
            ET.SubElement(result, f"{{{NS}}}profile", idref=profile)
        if target is not None:
            ET.SubElement(result, f"{{{NS}}}target").text = target
        for identity, status in rows:
            row = ET.SubElement(result, f"{{{NS}}}rule-result", idref=identity)
            if status is not None:
                ET.SubElement(row, f"{{{NS}}}result").text = status
    return root


def write_document(tmp_path, root=None):
    path = tmp_path / "content.xml"
    path.write_bytes(ET.tostring(root if root is not None else document()))
    return path


def inspect(path, **kwargs):
    return scap.inspect_scap(path, "benchmark_one", "001.002", **kwargs)


@pytest.mark.parametrize("build", ["17763", "20348", "26100"])
def test_exact_official_native_packages(build):
    manifest = yaml.safe_load((ROOT / "vars/scc_artifacts.yml").read_text())[
        "scc_artifacts"
    ]
    source = manifest["benchmarks"][build]
    path = (
        ROOT
        / "tests/integration/targets/windows_ops_test_scap_content_info/files"
        / source["filename"]
    )
    assert hashlib.sha256(path.read_bytes()).hexdigest() == source["sha256"]
    actual = scap.inspect_scap(
        path,
        source["benchmark_id"],
        source["version"],
        "xccdf_mil.disa.stig_profile_MAC-1_Classified",
    )
    assert actual["rule_count"] == source["rules"]
    assert actual["result_count"] == 0
    assert source["os"] in actual["title"]
    assert actual["rule_ids"] == sorted(set(actual["rule_ids"]))


def test_source_can_be_read_without_selecting_a_profile(tmp_path):
    actual = inspect(write_document(tmp_path))
    assert actual["title"] == "Native test benchmark"
    assert actual["profile_ids"] == [PROFILE]
    assert actual["target"] == "" and actual["statuses"] == {}


def test_zip_member_is_read_without_extracting_it(tmp_path):
    path = tmp_path / "content.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("parent/", "")
        archive.writestr("parent/native.XML", ET.tostring(document()))
        archive.writestr("readme.txt", "Non-XML members are not parsed")
    assert inspect(path)["rule_count"] == 2
    assert not (tmp_path / "parent").exists()


@pytest.mark.parametrize("members", [[], ["one.xml", "two.xml"]])
def test_ambiguous_archive_fails(tmp_path, members):
    path = tmp_path / "bad.zip"
    with ZipFile(path, "w") as archive:
        for name in members:
            archive.writestr(name, ET.tostring(document()))
    with pytest.raises(ValueError, match="exactly one SCAP XML"):
        inspect(path)


@pytest.mark.parametrize("archive", [False, True])
def test_size_limit_applies_before_xml_parsing(tmp_path, monkeypatch, archive):
    monkeypatch.setattr(scap, "MAX_XML_BYTES", 32)
    path = tmp_path / "large"
    if archive:
        with ZipFile(path, "w") as stream:
            stream.writestr("large.xml", b"x" * 33)
    else:
        path.write_bytes(b"x" * 33)
    with pytest.raises(ValueError, match="size limit"):
        inspect(path)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "utf-32"])
def test_dtd_or_entity_expansion_is_rejected(tmp_path, encoding):
    path = tmp_path / "entity.xml"
    path.write_bytes(
        '<!DOCTYPE x [<!ENTITY y "unsafe">]><x>&y;</x>'.encode(encoding)
    )
    with pytest.raises(ValueError, match="DTD and entity"):
        inspect(path)


def test_invalid_xml_has_a_parse_error(tmp_path):
    path = tmp_path / "broken.xml"
    path.write_text("<Benchmark")
    with pytest.raises(ET.ParseError):
        inspect(path)


def test_missing_file_is_not_an_empty_success(tmp_path):
    with pytest.raises(FileNotFoundError):
        inspect(tmp_path / "absent.xml")


@pytest.mark.parametrize(
    "root", [ET.Element("Benchmark"), ET.Element("unrelated")]
)
def test_wrong_namespace_or_missing_benchmark_fails(tmp_path, root):
    with pytest.raises(ValueError, match="exactly one XCCDF benchmark"):
        inspect(write_document(tmp_path, root))


def test_multiple_benchmarks_are_rejected(tmp_path):
    root = ET.Element("datastream")
    root.extend([document(), document()])
    with pytest.raises(ValueError, match="exactly one XCCDF benchmark"):
        inspect(write_document(tmp_path, root))


@pytest.mark.parametrize(
    "changes", [dict(benchmark="wrong_os"), dict(version="001.001")]
)
def test_cross_os_or_stale_content_fails(tmp_path, changes):
    with pytest.raises(ValueError, match="identity/version"):
        inspect(write_document(tmp_path, document(**changes)))


@pytest.mark.parametrize("rules", [(), ("",), ("one", "one")])
def test_missing_or_duplicate_source_rules_fail(tmp_path, rules):
    with pytest.raises(ValueError, match="rule definitions"):
        inspect(write_document(tmp_path, document(rules=rules)))


def test_unknown_profile_fails_before_scan(tmp_path):
    with pytest.raises(ValueError, match="not declared"):
        inspect(write_document(tmp_path), profile_id="another_profile")


def test_complete_result_retains_all_status_meanings(tmp_path):
    statuses = sorted(scap.RESULT_STATUSES)
    rules = tuple(f"rule_{i}" for i in range(len(statuses)))
    root = document(rules=rules, rows=list(zip(rules, statuses)))
    result = inspect(
        write_document(tmp_path, root),
        results=True,
        profile_id=PROFILE,
        expected_rules=rules,
        expected_targets=["SERVER.EXAMPLE.TEST."],
    )
    assert result["statuses"] == dict.fromkeys(statuses, 1)
    assert result["result_count"] == len(statuses)
    assert result["target"] == "server.example.test"


def test_result_cannot_substitute_for_source(tmp_path):
    root = document(rows=[("rule_one", "pass"), ("rule_two", "fail")])
    with pytest.raises(ValueError, match="substitute"):
        inspect(write_document(tmp_path, root))


def test_source_cannot_substitute_for_result(tmp_path):
    with pytest.raises(ValueError, match="exactly one XCCDF TestResult"):
        inspect(write_document(tmp_path), results=True)


def test_multiple_test_results_fail(tmp_path):
    root = document(rows=[("rule_one", "pass"), ("rule_two", "fail")])
    root.append(document(rows=[]).find(f"{{{NS}}}TestResult"))
    with pytest.raises(ValueError, match="exactly one XCCDF TestResult"):
        inspect(write_document(tmp_path, root), results=True)


@pytest.mark.parametrize("profile", [None, "wrong_profile"])
def test_wrong_or_missing_result_profile_fails(tmp_path, profile):
    root = document(
        rows=[("rule_one", "pass"), ("rule_two", "fail")], profile=profile
    )
    with pytest.raises(ValueError, match="Result profile"):
        inspect(
            write_document(tmp_path, root), results=True, profile_id=PROFILE
        )


@pytest.mark.parametrize("target", ["", None, "another.example.test"])
def test_wrong_or_missing_host_identity_fails(tmp_path, target):
    root = document(
        rows=[("rule_one", "pass"), ("rule_two", "fail")], target=target
    )
    with pytest.raises(ValueError, match="target"):
        inspect(
            write_document(tmp_path, root),
            results=True,
            expected_targets=["server.example.test"],
        )


@pytest.mark.parametrize(
    "rows", [[], [("rule_one", "pass"), ("rule_one", "pass")]]
)
def test_empty_or_duplicate_results_fail(tmp_path, rows):
    with pytest.raises(ValueError, match="identities"):
        inspect(write_document(tmp_path, document(rows=rows)), results=True)


@pytest.mark.parametrize(
    "rows,expected",
    [
        ([("rule_one", "pass")], None),
        ([("other", "pass"), ("rule_two", "fail")], None),
        ([("rule_one", "pass"), ("rule_two", "fail")], ["rule_one"]),
        ([("other", "pass")], ["other"]),
    ],
)
def test_partial_or_foreign_findings_fail(tmp_path, rows, expected):
    with pytest.raises(ValueError, match="partial"):
        inspect(
            write_document(tmp_path, document(rows=rows)),
            results=True,
            expected_rules=expected,
        )


@pytest.mark.parametrize("status", [None, "", "not_a_status"])
def test_unknown_status_never_becomes_a_pass(tmp_path, status):
    root = document(rows=[("rule_one", status), ("rule_two", "fail")])
    with pytest.raises(ValueError, match="assessment status"):
        inspect(write_document(tmp_path, root), results=True)
