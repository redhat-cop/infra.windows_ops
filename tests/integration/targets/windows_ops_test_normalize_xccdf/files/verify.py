"""Verify CFF identities, outcomes and private disk state independently."""

import json
from pathlib import Path
import sys

base = Path(sys.argv[1])
expected = json.loads(base.with_suffix(".expected.json").read_text())
report_file = base.with_suffix(".json")
post_file = Path(str(report_file) + ".ndjson")
report = json.loads(report_file.read_text())
lines = [json.loads(line) for line in post_file.read_text().splitlines()]
assert expected["rule_count"] == int(sys.argv[2])
assert report["version"] == "1.0.0"
assert report["scan_metadata"]["host"] == "inventory-" + base.name
assert report["scan_metadata"]["scanner"]["name"] == "custom"
assert report["scan_metadata"]["scanner"]["product"] == "scc"
assert report["scan_metadata"]["timestamp"] == "2026-12-17T12:00:00+00:00"
assert [f["rule_id"] for f in report["findings"]] == expected["control_ids"]
assert [f["stig_id"] for f in report["findings"]] == expected["control_ids"]
assert all(f["aap_impact"] == "unknown" for f in report["findings"])
assert all(
    f["severity"] in ["high", "medium", "low"] for f in report["findings"]
)
assert all(
    f["evidence"]["scanner_rule_id"].startswith("xccdf_mil.disa.")
    for f in report["findings"]
)
counts = expected["statuses"]
assert report["summary"] == {
    "total": expected["rule_count"] - counts["notselected"],
    "pass": counts["pass"] + counts["fixed"],
    "fail": counts["fail"],
    "error": counts["error"] + counts["unknown"],
    "not_applicable": counts["notapplicable"],
    "not_checked": counts["notchecked"] + counts["informational"],
}
assert lines[0]["_meta"] and lines[0]["finalize"]
assert lines[0]["ingestToken"] == "test-only-non-secret"
assert lines[1:] == report["findings"]
for path in [report_file, post_file]:
    assert path.stat().st_mode & 0o777 == 0o600
