"""Independently inspect public-module CFF and ingestion files."""

import json
from pathlib import Path
import stat
import sys

root, year, raw_level = sys.argv[1:]
level = int(raw_level)
base = Path(root)
receipt = json.loads((base / f"{year}-l{level}.json").read_text())
output = base / f"{year}-l{level}-cff.json"
report = json.loads(output.read_text())
rows = report["findings"]
assert report["version"] == "1.0.0"
assert report["scan_metadata"]["framework"] == "CIS_BENCHMARK"
assert report["scan_metadata"]["certification"]["status"] == "uncertified"
assert report["scan_metadata"]["hosts"] == [f"fixture_ws{year}"]
assert report["scan_metadata"]["source_reports"][0]["cis_level"] == level
assert not report["scan_metadata"]["source_reports"][0]["coverage"][
    "complete_profile_selected"
]
assert report["summary"]["pass"] == 0
assert report["summary"]["not_checked"] == len(rows) == level + 1
assert {r["rule_id"] for r in rows} == {
    "1.1.1",
    "1.2.3",
} | ({"2.3.7.1"} if level == 2 else set())
raw = {r["rule_id"]: r for r in receipt["control_results"]}
for row in rows:
    assert row["host"] == f"fixture_ws{year}"
    assert (
        row["benchmark_version"]
        == receipt["report_metadata"]["benchmark_version"]
    )
    assert row["cis_level"] == level
    assert not row["scored"]
    assert row["check_text"].startswith("Test-only instruction:")
    assert row["fix_text"].startswith("Test-only instruction:")
    assert (
        row["evidence"]["source_status"] == raw[row["rule_id"]]["status"]
    )
    actual = raw[row["rule_id"]]["current_value"]
    expected = raw[row["rule_id"]]["expected_value"]
    assert (
        row["evidence"]["actual_value"] == actual
        if isinstance(actual, str)
        else json.loads(row["evidence"]["actual_value"]) == actual
    )
    assert (
        row["evidence"]["expected_value"] == expected
        if isinstance(expected, str)
        else json.loads(row["evidence"]["expected_value"]) == expected
    )
    if row["rule_id"] == "2.3.7.1":
        assert row["recommendation_level"] == 2
post = Path(str(output) + ".ndjson")
lines = [json.loads(line) for line in post.read_text().splitlines()]
assert lines[0]["_meta"] and lines[0]["finalize"]
assert lines[0]["scanId"] == "test-cis-scan"
assert lines[0]["ingestToken"] == "test-only-token"
assert lines[1:] == rows
assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in (output, post))
print(json.dumps({"findings": len(rows), "verified": True}))
