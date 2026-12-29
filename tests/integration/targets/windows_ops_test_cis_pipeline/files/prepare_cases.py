"""Independent expectations for production CIS preparation and routing."""

import argparse
import json
from pathlib import Path

MODE = "Validate level, source mapping and complete profile selection"
DESTINATION = "Require an explicit destination"
SOURCES = "Require readable regular source metadata files"
SELECTION = "Validate explicit Windows inventory selection"
INGESTION = "Validate optional ingestion"
CASES = [
    ("normal", {}, [], 0, ""),
    ("check", {}, ["--check"], 0, ""),
    ("cli-level", {"cis_level": "2"}, [], 0, ""),
    ("bad-level", {"cis_level": 3}, [], 2, MODE),
    ("boolean-level", {"cis_level": True}, [], 2, MODE),
    ("bad-source-map", {"cis_rules_metadata_files": []}, [], 2, MODE),
    (
        "audit-override",
        {"windows_manage_cis_audit_only": False},
        [],
        2,
        MODE,
    ),
    (
        "disruptive-override",
        {"windows_manage_cis_allow_disruptive": True},
        [],
        2,
        MODE,
    ),
    (
        "suppress-report",
        {"windows_manage_cis_generate_report": False},
        [],
        2,
        MODE,
    ),
    (
        "suppress-check-report",
        {"windows_manage_cis_report_in_check_mode": False},
        [],
        2,
        MODE,
    ),
    (
        "profile-mismatch",
        {"windows_manage_cis_profile": "Level 2"},
        [],
        2,
        MODE,
    ),
    (
        "only-rules",
        {"windows_manage_cis_only_rules": ["1.1.1"]},
        [],
        2,
        MODE,
    ),
    (
        "skip-rules",
        {"windows_manage_cis_skip_rules": ["1.1.1"]},
        [],
        2,
        MODE,
    ),
    ("missing-source", {}, [], 2, SOURCES),
    ("symlink-source", {}, [], 2, SOURCES),
    (
        "no-targets",
        {"compliance_target_hosts": "absent_group"},
        [],
        2,
        SELECTION,
    ),
    (
        "localhost-target",
        {"compliance_target_hosts": "localhost"},
        [],
        2,
        SELECTION,
    ),
    ("no-destination", {}, [], 2, DESTINATION),
    (
        "missing-evidence",
        {},
        [],
        2,
        "Require an existing evidence directory",
    ),
    (
        "bad-staging-parent",
        {},
        [],
        2,
        "Create a unique execution-node workspace",
    ),
    ("http-api", {}, [], 2, INGESTION),
    ("url-credentials", {}, [], 2, INGESTION),
    ("disabled-tls", {"aap_validate_certs": False}, [], 2, INGESTION),
    ("zero-timeout", {"compliance_ingest_timeout": 0}, [], 2, INGESTION),
    ("excess-timeout", {"compliance_ingest_timeout": 301}, [], 2, INGESTION),
    ("limit", {}, ["--limit", "localhost"], 2, "Reject limits"),
    (
        "target-limit",
        {},
        ["--limit", "fixture_a,localhost"],
        2,
        "Reject limits",
    ),
    ("tags", {}, ["--tags", "partial"], 2, "Reject limits"),
    ("skip-tags", {}, ["--skip-tags", "partial"], 2, "Reject limits"),
]
MARKER = "caller-owned-keep"
SECRET = "prepare-secret-marker"
IDENTITY_BOUNDARY = (
    "Require a supported Member Server product and native build"
)
IDENTITIES = [
    (
        "server-2019",
        "Windows",
        "server",
        "10.0.17763.1",
        "fixture_a",
        "2019",
        "",
    ),
    (
        "server-2022",
        "Windows",
        "server",
        "10.0.20348.1",
        "fixture_a",
        "2022",
        "",
    ),
    (
        "server-2025",
        "Windows",
        "server",
        "10.0.26100.1",
        "fixture_a",
        "2025",
        "",
    ),
    (
        "workstation",
        "Windows",
        "workstation",
        "10.0.26100.1",
        "fixture_a",
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "dc",
        "Windows",
        "domain_controller",
        "10.0.20348.1",
        "fixture_a",
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "other-os",
        "RedHat",
        "server",
        "10.0.17763.1",
        "fixture_a",
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "unknown-build",
        "Windows",
        "server",
        "10.0.99999.1",
        "fixture_a",
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "short-version",
        "Windows",
        "server",
        "10.0",
        "fixture_a",
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "unsafe-alias",
        "Windows",
        "server",
        "10.0.17763.1",
        "unsafe/alias",
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "long-alias",
        "Windows",
        "server",
        "10.0.17763.1",
        "a" * 236,
        "",
        IDENTITY_BOUNDARY,
    ),
    (
        "missing-os-source",
        "Windows",
        "server",
        "10.0.20348.1",
        "fixture_a",
        "",
        "Require metadata for this exact OS",
    ),
]


def setup(root):
    inventory = {
        "all": {
            "hosts": {
                "localhost": {"ansible_connection": "local"},
                "fixture_a": {"ansible_connection": "local"},
            }
        },
    }
    (root / "inventory.json").write_text(json.dumps(inventory))
    port = json.loads((root / "server.json").read_text())["port"]
    result = []
    for name, overrides, flags, returncode, boundary in CASES:
        directory = root / ("prepare-" + name)
        directory.mkdir(mode=0o700)
        for parent in ("workspaces", "evidence"):
            (directory / parent).mkdir(mode=0o700)
            (directory / parent / "keep.txt").write_text(MARKER)
        values = {
            "cis_level": 1,
            "cis_rules_metadata_files": {
                "2019": str(root / "success/metadata.json")
            },
            "compliance_target_hosts": "fixture_a",
            "fetch_dest_dir": str(directory / "workspaces"),
            "cis_evidence_dir": str(directory / "evidence"),
        }
        values.update(overrides)
        if name == "no-destination":
            del values["cis_evidence_dir"]
        if name == "missing-evidence":
            values["cis_evidence_dir"] = str(directory / "absent")
        if name == "missing-source":
            values["cis_rules_metadata_files"] = {
                "2019": str(directory / "absent.json")
            }
        if name == "symlink-source":
            (directory / "source.json").symlink_to(
                root / "success/metadata.json"
            )
            values["cis_rules_metadata_files"] = {
                "2019": str(directory / "source.json")
            }
        if name == "bad-staging-parent":
            (directory / "parent-file").write_text(MARKER)
            values["fetch_dest_dir"] = str(directory / "parent-file")
        if name in {
            "http-api",
            "url-credentials",
            "disabled-tls",
            "zero-timeout",
            "excess-timeout",
        }:
            values.update(
                backstage_api_url=f"https://127.0.0.1:{port}/success",
                scan_id="prepare-scan",
                ingest_token=SECRET,
            )
            if name == "http-api":
                values["backstage_api_url"] = (
                    f"http://127.0.0.1:{port}/success"
                )
            if name == "url-credentials":
                values["backstage_api_url"] = (
                    f"https://user:{SECRET}@127.0.0.1:{port}/success"
                )
        path = directory / "settings.json"
        path.write_text(json.dumps(values))
        path.chmod(0o600)
        (directory / "inventory.json").write_text(json.dumps(inventory))
        result.append(
            {
                "name": name,
                "flags": flags,
                "rc": returncode,
                "boundary": boundary,
                "pipeline": name == "target-limit",
            }
        )
    for name, family, product, kernel, host, expected, boundary in IDENTITIES:
        name = "identity-" + name
        directory = root / ("prepare-" + name)
        directory.mkdir(mode=0o700)
        for parent in ("workspaces", "evidence"):
            (directory / parent).mkdir(mode=0o700)
            (directory / parent / "keep.txt").write_text(MARKER)
        values = {
            "fixture_target": host,
            "expected_os": expected,
            "ansible_facts": {
                "os_family": family,
                "os_product_type": product,
                "kernel": kernel,
            },
            "cis_rules_metadata_files": {"2019": "unused.json"}
            if name.endswith("missing-os-source")
            else {
                "2019": "unused.json",
                "2022": "unused.json",
                "2025": "unused.json",
            },
        }
        path = directory / "settings.json"
        path.write_text(json.dumps(values))
        path.chmod(0o600)
        (directory / "inventory.json").write_text(
            json.dumps({"all": {"hosts": {host: {}}}})
        )
        result.append(
            {
                "name": name,
                "flags": ["--check"],
                "script": "identity",
                "rc": 2 if boundary else 0,
                "boundary": boundary,
            }
        )
    print(json.dumps(result))


def verify(root, case, returncode, log_path):
    if case.startswith("identity-"):
        row = next(row for row in IDENTITIES if "identity-" + row[0] == case)
        name, expected_rc, boundary = case, 2 if row[-1] else 0, row[-1]
    else:
        name, _overrides, _flags, expected_rc, boundary = next(
            row for row in CASES if row[0] == case
        )
    assert returncode == expected_rc, (name, returncode, expected_rc)
    log = log_path.read_text()
    assert SECRET not in log, "Ingestion configuration leaked from preparation"
    assert "Synthetic policy" not in log, (
        "Source metadata leaked through diff mode"
    )
    if name == "target-limit":
        assert "Run the complete CIS workflow without" in log
        assert "TASK [Read native Windows identity" not in log
    elif expected_rc:
        assert "fixture_prepare_boundary=CIS | " + boundary in log
    else:
        assert "All assertions passed" in log
    directory = root / ("prepare-" + name)
    for parent in ("workspaces", "evidence"):
        assert sorted(p.name for p in (directory / parent).iterdir()) == [
            "keep.txt"
        ]
        assert (directory / parent / "keep.txt").read_text() == MARKER
    if name == "bad-staging-parent":
        assert (directory / "parent-file").read_text() == MARKER
    print(json.dumps({"case": case, "verified": True}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["setup", "verify"])
    parser.add_argument("root", type=Path)
    parser.add_argument("case", nargs="?")
    parser.add_argument("returncode", type=int, nargs="?")
    parser.add_argument("log_path", type=Path, nargs="?")
    args = parser.parse_args()
    if args.operation == "setup":
        setup(args.root)
    else:
        verify(args.root, args.case, args.returncode, args.log_path)
