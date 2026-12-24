# GNU General Public License v3.0+
"""Shared CFF 1.0 envelope, ingestion bodies and private atomic publication.

Extracted from the GPL-3.0 XCCDF normalizer in the Windows SCC component;
Original adaptation: stevefulme1/compliance-windows
at a766ac468022bb2e7c474bb5194e7f8531fe163e.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json
import os
import stat
import tempfile

CFF_SCANNERS = {
    "openscap",
    "powerstig",
    "insights",
    "qualys",
    "tenable",
    "rapid7",
    "ciscat",
    "scap_workbench",
    "custom",
}


def _validate_parent(path):
    """Validate that an output parent can be created without writing."""
    parent = os.path.dirname(os.path.abspath(path))
    existing = parent
    while not os.path.lexists(existing):
        existing = os.path.dirname(existing)
    if not os.path.isdir(existing):
        raise ValueError("Output parent path must be a directory")
    if not os.access(existing, os.W_OK | os.X_OK):
        raise ValueError("Output parent path is not writable")
    return parent


def _write_private(path, content, check_mode):
    """Atomically replace owned output with mode 0600, only when necessary."""
    if os.path.lexists(path):
        current = os.lstat(path)
        if not stat.S_ISREG(current.st_mode):
            raise ValueError(
                "Output paths must be regular files, not symlinks"
            )
        with open(path, encoding="utf-8") as stream:
            if (
                stream.read() == content
                and stat.S_IMODE(current.st_mode) == 0o600
            ):
                return False
    parent = _validate_parent(path)
    if check_mode:
        return True
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".cff-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def validate_sources(module):
    """Validate common source selection and POST composition requirements."""
    params = module.params
    sources = params["results_files"]
    if not sources or len(set(map(os.path.realpath, sources))) != len(sources):
        raise ValueError("results_files must be nonempty and unique")
    if params.get("target_host") and len(sources) != 1:
        raise ValueError("target_host requires exactly one result file")
    if params.get("compose_post_body") and not params.get("scan_id"):
        raise ValueError("compose_post_body requires scan_id")
    return sources


def publish_findings(
    module, sources, hosts, findings, scans,
    default_profile_name="XCCDF Compliance Scan", source_reports=False,
):
    """Publish already validated findings through one private CFF writer."""
    params = module.params
    summary = dict.fromkeys(
        ("pass", "fail", "error", "not_applicable", "not_checked"), 0
    )
    for finding in findings:
        summary[finding["status"]] += 1
    summary["total"] = len(findings)
    certification = {
        "status": params["certification_status"],
        "authority": params["certification_authority"],
    }
    scanner = params["scanner_name"]
    frameworks = {scan["framework"] for scan in scans}
    framework = {
        "DISA_STIG": "DISA_STIG",
        "CIS": "CIS_BENCHMARK",
    }.get(
        params["framework"],
        next(iter(frameworks)) if len(frameworks) == 1 else "CUSTOM",
    )
    report = {
        "version": "1.0.0",
        "scan_metadata": {
            "scan_id": params.get("scan_id", ""),
            "profile_id": params.get("profile_id") or scans[0]["profile_id"],
            "profile_name": params["profile_name"] or default_profile_name,
            "framework": framework,
            "scanner": {
                "name": scanner if scanner in CFF_SCANNERS else "custom",
                "product": scanner,
                "version": params.get("scanner_version", ""),
                "tier": params.get("scanner_tier", 2),
            },
            "timestamp": max(scan["timestamp"] for scan in scans),
            "host": hosts[0] if len(hosts) == 1 else "multiple",
            "hosts": hosts,
            "certification": certification,
        },
        "findings": findings,
        "summary": summary,
    }
    if source_reports:
        report["scan_metadata"]["source_reports"] = scans
    output_file = params["output_file"]
    outputs = {output_file: json.dumps(report, indent=2) + "\n"}
    post_file = ""
    if params.get("compose_post_body"):
        if params["post_body_format"] == "ndjson":
            post_file = output_file + ".ndjson"
            preamble = {
                "_meta": True,
                "scanId": params["scan_id"],
                "ingestToken": params["ingest_token"],
                "finalize": params["finalize"],
                "scanner": scanner,
                "framework": framework,
                "certification": certification,
            }
            outputs[post_file] = "".join(
                json.dumps(row, separators=(",", ":")) + "\n"
                for row in [preamble] + findings
            )
        else:
            post_file = output_file + ".post.json"
            outputs[post_file] = json.dumps(
                {
                    "scanId": params["scan_id"],
                    "ingestToken": params["ingest_token"],
                    "findings": findings,
                    "finalize": params["finalize"],
                }
            )
    source_realpaths = set(map(os.path.realpath, sources))
    if any(
        os.path.realpath(path) in source_realpaths for path in outputs
    ):
        raise ValueError("Output must not overwrite a result input")
    # Preflight every output before any replacement, including check mode.
    changes = [
        _write_private(path, body, True) for path, body in outputs.items()
    ]
    if not module.check_mode:
        for path, body in outputs.items():
            _write_private(path, body, False)
    result = dict(
        changed=any(changes),
        hosts_processed=len(hosts),
        total_findings=len(findings),
        summary=summary,
        output_file=output_file,
    )
    if post_file:
        result["post_file"] = post_file
    return result


ARGUMENT_SPEC = dict(
    results_files=dict(type="list", elements="path", required=True),
    output_file=dict(type="path", required=True),
    profile_name=dict(type="str", default=None),
    profile_id=dict(type="str", default=""),
    scanner_version=dict(type="str", default=""),
    scanner_tier=dict(type="int", default=2, choices=[1, 2, 3]),
    framework=dict(
        type="str", default="auto", choices=["auto", "DISA_STIG", "CIS"]
    ),
    certification_status=dict(
        type="str",
        default="uncertified",
        choices=["certified", "conformant", "uncertified"],
    ),
    certification_authority=dict(type="str", default=""),
    scanner_name=dict(type="str", default="openscap"),
    target_host=dict(type="str", default=""),
    compose_post_body=dict(type="bool", default=False),
    scan_id=dict(type="str", default=""),
    ingest_token=dict(type="str", default="", no_log=True),
    finalize=dict(type="bool", default=False),
    post_body_format=dict(
        type="str", default="ndjson", choices=["json", "ndjson"]
    ),
)
