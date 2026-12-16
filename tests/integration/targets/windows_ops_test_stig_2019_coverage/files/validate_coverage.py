"""Validate the Windows Server 2019 rule treatment ledger."""

import json
from pathlib import Path
import sys
import yaml

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
source = yaml.safe_load((role / "vars/stig_2019_v3r9.yml").read_text())
rules = source["windows_manage_stig_2019_catalog"]
ledger = json.loads(
    (
        root
        / "docs/compliance-2026-12-01/stig/windows-server-2019/validation"
        / "results.json"
    ).read_text()
)
assert len(ledger["rules"]) == len(rules) == 282
assert {r["stig_id"] for r in ledger["rules"]} == {r["stig_id"] for r in rules}
assert len({r["stig_id"] for r in ledger["rules"]}) == 282
assert not (role / "vars/stig_2019_v3r7.yml").exists()
byid = {r["stig_id"]: r for r in rules}
manual = (
    root
    / "docs/compliance-2026-12-01/stig/windows-server-2019/validation"
    / "manual-configuration.md"
).read_text()
for row in ledger["rules"]:
    source_rule = byid[row["stig_id"]]
    assert row["rule_id"] == source_rule["rule_id"]
    assert row["rule_version"] == source_rule["rule_version"]
    assert (
        row["source_sha256"]
        == source["windows_manage_stig_benchmark_metadata"]["source_sha256"]
    )
    assert row["source_check"] == source_rule["check"]
    assert row["source_fix"] == source_rule["fix"]
    assert row["manual_documented"]
    anchor = f'id="{row["stig_id"].lower()}"'
    assert anchor in manual
    section = manual.split(anchor, 1)[1].split('<a id="', 1)[0]
    assert source_rule["check"] in section
    assert source_rule["fix"] in section
    assert row["domain_validation"] == (
        "PENDING_FIXTURE"
        if row["domain_related"]
        else "NOT_REQUIRED_FOR_STANDALONE"
    )
    assert row["automation_kind"] == source_rule["kind"]
    if row["automation_path_present"]:
        assert source_rule["kind"] != "manual"
        assert (root / row["automation_path"]).is_file()
    else:
        assert source_rule["kind"] == "manual"
        assert row["decision_required"]
    assert row["validation_status"] != "PASS" or row["evidence"]
print(
    json.dumps({
        "official_rules_accounted_for": 282,
        "manual_procedures": 282,
        "domain_claims_require_fixture": True,
    })
)
