"""Compare shipped rule identities and instructions with the DISA XML."""

import hashlib
import gzip
import json
import re
import runpy
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import yaml

repo = Path(sys.argv[1]).resolve()
role = repo / "roles/windows_manage_stig"
data = yaml.safe_load((role / "vars/stig_2025_v1r4.yml").read_text())
rules = data["windows_manage_stig_2025_catalog"]
xml = (
    repo
    / "tests/integration/targets/windows_ops_test_windows_manage_stig"
    / "files/2025"
    / "U_MS_Windows_Server_2025_STIG_V1R4_Manual-xccdf.xml.gz"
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
writer = (role / "files/2025/write_account_policy.ps1").read_text()
allowed_keys = re.search(
    r"\[ValidateSet\((.*?)\)\]\s*\[string\]\$Key", writer, re.S,
)
assert allowed_keys
assert set(re.findall(r"'([^']+)'", allowed_keys[1])) == {
    rule["key"] for rule in rules if rule["kind"] == "account_policy"
}
assert {
    rule["section"] for rule in rules if rule["kind"] == "account_policy"
} == {"System Access"}
assert len(rules) == len(actual) == len(upstream) == 291
assert set(actual) == set(upstream)
assert "V-205728" not in actual
assert actual["V-278103"]["settings"][0]["allowed"] == [0, 1]
assert actual["V-278173"]["kind"] == "strong_mapping_2025"
assert actual["V-278173"]["applies_to"] == "dc"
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
    category = (
        "user_rights_assignment" if rule["category"] == "user_rights"
        else rule["category"]
    )
    implementation = yaml.safe_load((
        role / f"tasks/2025/{category}.yml"
    ).read_text())
    predicate = (
        f"windows_manage_stig_2025_control.kind == '{rule['kind']}'"
    )
    assert any(t.get("when") == predicate for t in implementation), vid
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
assert actual["V-278203"]["settings"][0]["name"] == "DisablePasswordChange"
assert actual["V-278233"]["settings"][0]["name"] == "EnableUIADesktopToggle"
assert (
    actual["V-278025"]["settings"][0]["path"]
    == "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10"
)
assert actual["V-278025"]["settings"][0]["data"] == 4
assert actual["V-278207"]["settings"][0]["canonical_text"].startswith(
    "You are accessing a U.S. Government"
)
assert all(r["rule_version"] != "WN25-SO-000140" for r in rules)
assert (
    len(actual["V-278087"]["settings"])
    == len(actual["V-278090"]["settings"])
    == 2
)
assert actual["V-278138"]["kind"] == "filesystem_acl_2025"
assert actual["V-278240"]["kind"] == "zone_2025"
assert (
    actual["V-278106"]["settings"][0]["data"]
    == "{{ windows_manage_stig_2025_security_log_size_kb | int }}"
)
assert (
    actual["V-278190"]["runtime_check"] == "credential_guard"
    and actual["V-278190"]["domain_only"]
)
assert actual["V-278183"]["principals"] == ["S-1-5-32-544", "S-1-5-11"]
assert actual["V-278186"]["principals"] == []
assert not any(r["rule_version"] == "WN25-AC-000070" for r in rules)
assert actual["V-278104"]["settings"][0]["allowed"] == [0, 1, 2, 99, 100]
assert (
    actual["V-278163"]["settings"][0]["name"]
    == "LDAPServerEnforceIntegrity"
)
assert actual["V-278163"]["settings"][0]["data"] == 1
assert actual["V-278131"]["kind"] == "transcription_2025"
assert not actual["V-278230"]["sharepoint_exception"]
assert actual["V-278055"]["audit_type"] == "success"
assert actual["V-278069"]["subcategory"] == "Authorization Policy Change"
assert actual["V-278017"]["kind"] == "wifi"
assert actual["V-278018"]["service_name"] == "bthserv"
assert sum(r["kind"] == "openssh" for r in rules) == 11
assert actual["V-278019"]["feature"] == "PNRP"
assert actual["V-278019"]["allow_missing_feature"]
assert [r["stig_id"] for r in rules if r.get("allow_missing_feature")] == [
    "V-278019", "V-278026"
]
assert actual["V-278026"]["feature"] == "PowerShell-V2"
assert "September 2025" in actual["V-278026"]["missing_feature_reason"]
for rule in rules:
    if rule["kind"] == "feature":
        assert rule["feature"].lower() in rule["check"].lower()
        if rule.get("allow_missing_feature"):
            assert rule["missing_feature_reason"].strip(), rule["stig_id"]
# Source-specific gates and subtypes must survive descriptor generation.
assert actual["V-278046"]["exclude_core"]
assert actual["V-278108"]["unclassified_only"]
for vid in ["V-278197", "V-278198", "V-278204"]:
    assert actual[vid]["applies_to"] == "member"
assert actual["V-278018"]["forbidden_start_modes"] == ["auto", "delayed"]
for rule in rules:
    if rule["kind"] == "openssh":
        assert rule["openssh_check"] == (
            "service" if rule["rule_version"] == "WN25-SH-000010"
            else "manual"
        ), rule["stig_id"]
# Bind each audit subcategory/flag to the check's explicit recommendation.
for rule in rules:
    if rule["kind"] != "audit_policy":
        continue
    source = upstream[rule["stig_id"]].findtext(
        "x:check/x:check-content", namespaces=ns
    )
    endings = re.findall(
        r">>\s*([^>\n]+?)\s+-\s+(Success|Failure)\s*$",
        source, re.I | re.M,
    )
    if endings:
        subcategory, flag = endings[-1]
        # DISA spells the policy-change item with an extra display prefix.
        subcategory = subcategory.removeprefix("Audit ")
    else:
        match = re.search(
            r'If "Audit ([^"]+)" is not set to "(Success|Failure)"',
            source,
        )
        assert match, rule["stig_id"]
        subcategory, flag = match.groups()
    assert rule["subcategory"].lower() == subcategory.lower()
    assert rule["audit_type"] == flag.lower()
# Check execution semantics against independent source tables, not copied text.
validate_registry = runpy.run_path(str(
    Path(__file__).with_name("validate_registry_semantics.py")
))["validate_registry_semantics"]
for rule in rules:
    if rule["kind"] == "registry":
        validate_registry(
            rule, upstream[rule["stig_id"]].findtext(
                "x:check/x:check-content", namespaces=ns
            ), data["windows_manage_stig_benchmark_metadata"]["os_version"],
        )
validate_features = runpy.run_path(str(
    Path(__file__).with_name("validate_feature_evidence.py")
))["validate_feature_evidence"]
validate_features(role, rules)
print(
    json.dumps(
        {
            "rules_validated_against_disa": len(rules),
            "identity_and_instruction_parity": True,
        }
    )
)
