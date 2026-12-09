"""Compare shipped rule identities and instructions with the DISA XML."""

import hashlib
import gzip
import json
import runpy
import re
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import yaml

repo = Path(sys.argv[1]).resolve()
role = repo / "roles/windows_manage_stig"
data = yaml.safe_load((role / "vars/stig_2022_v2r11.yml").read_text())
rules = data["windows_manage_stig_canonical_catalog"]
xml = (
    repo
    / "tests/integration/targets/windows_ops_test_windows_manage_stig"
    / "files/2022"
    / "U_MS_Windows_Server_2022_STIG_V2R11_Manual-xccdf.xml.gz"
)
source_bytes = gzip.decompress(xml.read_bytes())
assert (
    hashlib.sha256(source_bytes).hexdigest()
    == data["windows_manage_stig_benchmark_metadata"]["source_sha256"]
)
document = ET.fromstring(source_bytes)
ns = {"x": document.tag.split("}")[0].strip("{")}
upstream = {
    g.attrib["id"]: g.find("x:Rule", ns)
    for g in document.findall("x:Group", ns)
}
actual = {rule["stig_id"]: rule for rule in rules}
assert len(rules) == len(actual) == len(upstream) == 277
assert set(actual) == set(upstream)
assert "V-205728" not in actual
assert actual["V-254356"]["settings"][0]["allowed"] == [1, 3]
assert actual["V-271427"]["kind"] == "manual"
assert actual["V-271427"]["applies_to"] == "dc"
for vid, source in upstream.items():
    rule = actual[vid]
    assert rule["rule_id"] == source.attrib["id"], vid
    assert rule["rule_version"] == source.findtext(
        "x:version", namespaces=ns
    ), vid
    assert (
        rule["title"] == source.findtext("x:title", namespaces=ns).strip()
    ), vid
    assert (
        rule["severity"]
        == {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}[
            source.attrib["severity"]
        ]
    ), vid
    assert (
        rule["check"]
        == source.findtext("x:check/x:check-content", namespaces=ns).strip()
    ), vid
    assert (
        rule["fix"] == source.findtext("x:fixtext", namespaces=ns).strip()
    ), vid
    assert rule["cci"] == [
        i.text
        for i in source.findall("x:ident", ns)
        if (i.text or "").startswith("CCI-")
    ], vid
    assert rule["check_reference"] == [
        dict(
            c.attrib,
            content_refs=[
                dict(r.attrib) for r in c.findall("x:check-content-ref", ns)
            ],
        )
        for c in source.findall("x:check", ns)
    ], vid
    assert rule["fix_reference"] == [
        dict(f.attrib) for f in source.findall("x:fixtext", ns)
    ], vid
    assert rule["kind"] in [
        "registry",
        "account_policy",
        "audit_policy",
        "user_right",
        "feature",
        "probe",
        "manual",
    ], vid
    if rule["kind"] != "manual":
        handler = role / f'tasks/canonical/checks/{rule["kind"]}.yml'
        assert handler.is_file(), vid
    if rule["kind"] == "registry":
        for setting in rule["settings"]:
            assert setting["name"].lower() in rule["check"].lower(), vid
            assert (
                setting["path"].replace("HKLM:", "").strip("\\").lower()
                in rule["check"].lower()
            ), vid
    if rule["kind"] == "audit_policy":
        assert rule["subcategory"].lower() in rule["check"].lower(), vid
        assert rule["audit_type"] in rule["check"].lower(), vid
assert actual["V-254453"]["settings"][0]["name"] == "DisablePasswordChange"
assert actual["V-254483"]["settings"][0]["name"] == "EnableUIADesktopToggle"
assert (
    actual["V-254277"]["settings"][0]["path"]
    == "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10"
)
assert actual["V-254277"]["settings"][0]["data"] == 4
assert actual["V-254457"]["settings"][0]["canonical_text"].startswith(
    "You are accessing a U.S. Government"
)
assert all(r["rule_version"] != "WN22-SO-000140" for r in rules)
assert (
    len(actual["V-254340"]["settings"])
    == len(actual["V-254343"]["settings"])
    == 2
)
assert actual["V-254391"]["kind"] == "manual"
assert actual["V-254490"]["kind"] == "manual"
assert (
    actual["V-254359"]["settings"][0]["data"]
    == "{{ windows_manage_stig_2022_security_log_size_kb | int }}"
)
assert (
    actual["V-254441"]["runtime_check"] == "credential_guard"
    and actual["V-254441"]["domain_only"]
)
assert actual["V-254434"]["principals"] == ["S-1-5-32-544", "S-1-5-11"]
assert actual["V-254437"]["principals"] == []

# Derive alternatives from the independent check. Its prohibited-3 note
# is not an accepted choice.
delivery_check = upstream["V-254357"].findtext(
    "x:check/x:check-content", namespaces=ns
)
source_modes = [
    int(value, 16)
    for value in re.findall(
        r"^(?:Value:\s*)?\s*0x([0-9a-f]+)\s*\(",
        delivery_check, re.I | re.M,
    )
]
assert source_modes == [0, 1, 2, 99]
delivery = actual["V-254357"]["settings"][0]
assert delivery["comparator"] == "one_of"
assert delivery["allowed"] == source_modes
assert delivery["data"] in source_modes
assert not delivery["allow_absent"]
transcription = actual["V-254384"]
assert "icacls" in transcription["check"].lower()
assert "write-only" in transcription["check"].lower()
assert "*.*" in transcription["check"]
assert transcription["kind"] == "manual"
assert transcription["category"] == "manual_controls"
assert "settings" not in transcription
# Check execution semantics against independent source tables, not copied text.
validate_registry = runpy.run_path(str(
    xml.parents[1] / "validate_registry_semantics.py"
))["validate_registry_semantics"]
for rule in rules:
    if rule["kind"] == "registry":
        validate_registry(
            rule, upstream[rule["stig_id"]].findtext(
                "x:check/x:check-content", namespaces=ns
            ), data["windows_manage_stig_benchmark_metadata"]["os_version"],
        )
print(
    json.dumps(
        {
            "rules_validated_against_disa": len(rules),
            "identity_and_instruction_parity": True,
        }
    )
)
