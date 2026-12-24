"""Prepare offline fixtures without duplicating licensed publication text."""

import hashlib
import json
from pathlib import Path
import sys

import yaml


root, output = map(Path, sys.argv[1:])
capture_root = Path(__file__).parent / "cis"
capture_manifest = json.loads(
    (capture_root / "capture-manifest.json").read_text()
)
versions = {"2019": "5_0_1", "2022": "5_1_0", "2025": "2_1_1"}
for year, version in versions.items():
    source = yaml.safe_load(
        (
            root
            / f"roles/windows_manage_cis/vars/cis_{year}_v{version}.yml"
        ).read_text()
    )
    benchmark = source["windows_manage_cis__benchmark"]
    # Membership is sourced from the shipped catalog, not copied into another
    # maintained ruleset. Test-only instructions exercise enrichment, not the
    # correctness of official audit/fix prose (covered by source review).
    metadata = dict(
        benchmark=benchmark["benchmark"],
        version=benchmark["version"],
        pdf_sha256=benchmark["pdf_sha256"],
        source_recommendations=len(source["windows_manage_cis__catalog"]),
        rules=[
            dict(
                rule_id=r["rule_id"],
                title=r["title"],
                profiles=r["profiles"],
                assessment=r["assessment"],
                sections={
                    "Description": "Test-only source description.",
                    "Audit": (
                        "Test-only instruction: independently read policy."
                    ),
                    "Remediation": (
                        "Test-only instruction: apply approved policy."
                    ),
                },
            )
            for r in source["windows_manage_cis__catalog"]
        ],
    )
    (output / f"{year}-metadata.json").write_text(json.dumps(metadata))
    for level in (1, 2):
        receipt = Path(__file__).parent / "cis" / f"{year}-l{level}.json"
        raw = receipt.read_bytes()
        if (
            hashlib.sha256(raw).hexdigest()
            != capture_manifest["receipts"][receipt.name]
        ):
            raise ValueError("Native receipt capture hash mismatch")
        (output / receipt.name).write_bytes(raw)
