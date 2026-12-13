"""Check exact 2022 treatment accounting, separately from qualification."""

import json
from pathlib import Path
import re
import sys

import yaml

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
source = yaml.safe_load((role / "vars/stig_2022_v2r11.yml").read_text())
rules = source["windows_manage_stig_2022_catalog"]
folder = (
    root / "docs/compliance-2026-12-01/stig/windows-server-2022/validation"
)
ledger = (folder / "RESULTS.md").read_text()
manual = (folder / "manual-configuration.md").read_text()
rows = {}
for line in ledger.splitlines():
    match = re.match(r"\| \[(V-\d+)\]\(", line)
    if match:
        assert match[1] not in rows, match[1]
        rows[match[1]] = re.split(r"(?<!\\)\|", line)[1:-1]
assert len(rows) == len(rules) == 277
assert set(rows) == {rule["stig_id"] for rule in rules}
assert not (role / "vars/stig_2022_v2r7.yml").exists()
metadata = source["windows_manage_stig_benchmark_metadata"]
assert metadata["source_sha256"] in ledger
for control in rules:
    vid = control["stig_id"]
    row = rows[vid]
    assert len(row) == 5, vid
    assert f"[`{control['kind']}`]" in row[2], vid
    target = re.search(r"\]\(([^)]+)\)", row[2])[1]
    implementation = (folder / target).resolve()
    assert implementation.is_file() and implementation.stat().st_size, vid
    category = (
        "user_rights_assignment" if control["category"] == "user_rights"
        else control["category"]
    )
    assert implementation == role / f"tasks/2022/{category}.yml", vid
    anchor = f'<a id="{vid.lower()}"></a>'
    assert manual.count(anchor) == 1, vid
    assert f"manual-configuration.md#{vid.lower()}" in row[3], vid
    # Multiple anchors may share one responsibility section, but every anchor
    # must lead to actual human instructions rather than only a source link.
    following = manual.split(anchor, 1)[1]
    section = following[following.index("## "):].split("\n## ", 1)[0]
    body = section.split("**Rules:**", 1)[1].split("\n\n", 1)[1]
    body = re.sub(r'<a id="[^"]+"></a>', "", body).strip()
    assert len(body) > 50, vid
    # The table records qualification context, never fabricated PASS claims.
    assert "PASS" not in row[4], vid
    if control["domain_only"] or control["applies_to"] == "dc":
        assert "pending" in row[4].lower(), vid
print(json.dumps({
    "official_rules_accounted_for": len(rows),
    "manual_procedures": len(rules),
    "qualification_is_separate": True,
}))
