"""Require exact 2022 coverage/manual accounting without inflating qualification."""

import json
from pathlib import Path
import sys
import yaml

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
source = yaml.safe_load((role / "vars/stig_2022_v2r11.yml").read_text())
rules = source["windows_manage_stig_2022_catalog"]
folder = root / "docs/compliance-2026-12-01/stig/windows-server-2022/validation"
ledger = json.loads((folder / "results.json").read_text())
manual = (folder / "manual-configuration.md").read_text()
assert len(ledger["rules"]) == len(rules) == 277
assert {r["stig_id"] for r in ledger["rules"]} == {r["stig_id"] for r in rules}
assert len({r["stig_id"] for r in ledger["rules"]}) == 277
assert not (role / "vars/stig_2022_v2r7.yml").exists()
byid = {r["stig_id"]: r for r in rules}
for row in ledger["rules"]:
    control = byid[row["stig_id"]]
    assert row["rule_id"] == control["rule_id"]
    assert row["rule_version"] == control["rule_version"]
    assert (
        row["source_sha256"]
        == source["windows_manage_stig_benchmark_metadata"]["source_sha256"]
    )
    assert row["automation_kind"] == control["kind"]
    assert row["manual_documented"] and row["manual_requirements"]
    assert f'id="{row["stig_id"].lower()}"' in manual
    assert control["check"] in manual and control["fix"] in manual
    assert row["automation_path_present"]
    assert (root / row["automation_path"]).is_file()
    assert (root / row["automation_path"]).stat().st_size > 0
    assert row["validation_status"] != "PASS" or row["evidence"]
    if row["domain_related"]:
        assert row["domain_validation"] == "PENDING_FIXTURE"
print(
    json.dumps(
        {
            "official_rules_accounted_for": 277,
            "manual_procedures": 277,
            "qualification_is_separate": True,
        }
    )
)
