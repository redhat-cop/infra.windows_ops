"""Compare shipped rule identities and instructions with the DISA XML."""

import hashlib
import gzip
import json
import runpy
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import yaml

repo = Path(sys.argv[1]).resolve()
role = repo / "roles/windows_manage_stig"
data = yaml.safe_load((role / "vars/stig_2019_v3r9.yml").read_text())
rules = data["windows_manage_stig_2019_catalog"]
xml = (
    repo
    / "tests/integration/targets/windows_ops_test_windows_manage_stig"
    / "files/2019"
    / "U_MS_Windows_Server_2019_STIG_V3R9_Manual-xccdf.xml.gz"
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
assert len(rules) == len(actual) == len(upstream) == 282
assert set(actual) == set(upstream)
assert "V-205728" not in actual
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
        "dc_certificate_2019",
        "dc_dedicated_2019",
        "dc_storage_2019",
        "type1_2019",
        "krbtgt_2019",
        "certificates_2019",
        "rename_2019",
        "time_2019",
        "zone_2019",
        "ldap_2019",
        "ftp_2019",
        "lifecycle_2019",
        "features_2019",
        "administrators_2019",
        "user_pki_2019",
        "orphan_rights_2019",
        "printers_2019",
        "kerberos_gpo_2019",
        "directory_acl_2019",
        "directory_audit_2019",
        "filesystem_acl_2019",
        "registry_acl_2019",
        "endpoint_2019",
        "fim_2019",
        "audit_archive_2019",
        "bitlocker_2019",
        "fbca_certificates_2019",
        "firmware_2019",
        "transport_2019",
        "applocker_2019",
        "certificate_files_2019",
        "identity_2019",
        "passwords_2019",
        "shares_2019",
        "support_2019",
        "volumes_2019",
        "event_file_acl_2019",
        "account_flags",
        "firewall",
        "tpm",
        "antivirus",
    ], vid
    if rule["kind"] != "manual":
        handler = role / f'tasks/2019/checks/{rule["kind"]}.yml'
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
assert actual["V-205815"]["settings"][0]["name"] == "DisablePasswordChange"
assert actual["V-205716"]["settings"][0]["name"] == "EnableUIADesktopToggle"
assert (
    actual["V-205684"]["settings"][0]["path"]
    == "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10"
)
assert actual["V-205684"]["settings"][0]["data"] == 4
assert actual["V-205631"]["settings"][0]["canonical_text"].startswith(
    "You are accessing a U.S. Government"
)
assert actual["V-205632"]["settings"][0]["name"] == "LegalNoticeCaption"
assert (
    len(actual["V-205862"]["settings"])
    == len(actual["V-205864"]["settings"])
    == 2
)
assert actual["V-205739"]["kind"] == "filesystem_acl_2019"
assert actual["V-205924"]["kind"] == "zone_2019"
assert (
    actual["V-205797"]["settings"][0]["data"]
    == "{{ windows_manage_stig_2019_security_log_size_kb | int }}"
)
assert (
    actual["V-205907"]["runtime_check"] == "credential_guard"
    and actual["V-205907"]["domain_only"]
)
assert actual["V-205671"]["principals"] == ["S-1-5-32-544", "S-1-5-11"]
assert actual["V-205674"]["principals"] == []
# Validate behavior against independent source tables as well as identity.
validate_registry = runpy.run_path(
    str(Path(__file__).with_name("validate_registry_semantics.py"))
)["validate_registry_semantics"]
for rule in rules:
    if rule["kind"] == "registry":
        validate_registry(
            rule,
            upstream[rule["stig_id"]].findtext(
                "x:check/x:check-content", namespaces=ns
            ),
            "2019",
        )
print(
    json.dumps({
        "rules_validated_against_disa": len(rules),
        "identity_and_instruction_parity": True,
    })
)
