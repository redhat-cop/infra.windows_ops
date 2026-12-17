"""Shared, fail-closed XCCDF to CFF 1.0 normalization.

Adapted from the GPL-3.0 security.compliance_windows prototype,
stevefulme1/compliance-windows at a766ac468022bb2e7c474bb5194e7f8531fe163e.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from datetime import datetime, timezone
import json
import os
import re
import stat
import tempfile
import xml.etree.ElementTree as ET
from zipfile import BadZipFile

from ansible_collections.infra.windows_ops.plugins.module_utils.scap import (
    read_document,
    XCCDF_NAMESPACES,
)

try:
    import yaml
except ImportError:
    yaml = None


SEVERITY_MAP = {"high": "high", "medium": "medium", "low": "low"}
STATUS_MAP = {
    "pass": "pass",
    "fail": "fail",
    "error": "error",
    "unknown": "error",
    "notapplicable": "not_applicable",
    "notchecked": "not_checked",
    # Informational observations do not establish compliance (XCCDF 1.2).
    "informational": "not_checked",
    "fixed": "pass",
}
SKIP_STATUSES = {"notselected"}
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


def _extract_vuln_discussion(raw):
    """Extract useful DISA description text without truncating instructions."""
    match = re.search(r"<VulnDiscussion>(.*?)</VulnDiscussion>", raw, re.S)
    return (match.group(1) if match else re.sub(r"<[^>]+>", "", raw)).strip()


def load_rules_metadata_map(filepath):
    """Load explicit metadata, failing visibly on missing or invalid input."""
    if not filepath:
        return {}
    if yaml is None:
        raise ValueError("rules_metadata_file requires PyYAML")
    with open(filepath, encoding="utf-8") as stream:
        try:
            content = yaml.safe_load(stream)
        except yaml.YAMLError as exc:
            raise ValueError("Invalid rules metadata YAML") from exc
    if not isinstance(content, dict) or not isinstance(
        content.get("rules"), list
    ):
        raise ValueError("Rules metadata must contain a rules list")
    result = {}
    for rule in content["rules"]:
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            raise ValueError("Each metadata rule requires a string id")
        entry = {}
        for key in ("aap_impact", "aap_impact_reason", "fix_text"):
            if key in rule:
                if not isinstance(rule[key], str):
                    raise ValueError("Rule metadata values must be strings")
                entry[key] = rule[key]
        keys = (rule["id"], rule.get("stig_id", ""))
        if not rule["id"] or any(not isinstance(key, str) for key in keys):
            raise ValueError("Metadata identifiers must be strings")
        for key in dict.fromkeys(keys):
            if key:
                if not isinstance(key, str) or key in result:
                    raise ValueError("Metadata identifiers must be unique")
                result[key] = entry
    return result


def extract_host_from_filename(filepath):
    """Read legacy scanner filenames when native target identity is absent."""
    basename = os.path.basename(filepath)
    match = re.fullmatch(r"xccdf-results-(.+?)(?:__\d+)?\.xml", basename)
    return match.group(1) if match else basename


def find_ns(root):
    """Require a supported XCCDF namespace."""
    for namespace in XCCDF_NAMESPACES:
        if root.tag.startswith("{" + namespace + "}"):
            return namespace
    raise ValueError("Expected an XCCDF 1.1 or 1.2 document")


def _text(node, tag):
    element = node.find(tag)
    return "".join(element.itertext()).strip() if element is not None else ""


def _rule_metadata(benchmark, ns):
    """Prefer current DISA IDs over historical cross-references."""
    groups = {}
    for group in benchmark.iter(ns + "Group"):
        match = re.search(r"(?:^|_)V-(\d+)$", group.get("id", ""))
        if match:
            for rule in group.findall(ns + "Rule"):
                groups[rule.get("id")] = "V-" + match.group(1)
    metadata = {}
    for rule in benchmark.iter(ns + "Rule"):
        rule_id = rule.get("id", "")
        if not rule_id or rule_id in metadata:
            raise ValueError("Rule definitions must be named and unique")
        native = re.search(r"_SV-(\d+)r\d+_rule$", rule_id)
        stig_id = "V-" + native.group(1) if native else groups.get(rule_id, "")
        if native and groups.get(rule_id, stig_id) != stig_id:
            raise ValueError("DISA rule and group vulnerability IDs disagree")
        identities = [
            (ident.text or "").strip() for ident in rule.iter(ns + "ident")
        ]
        # SV-/SRG- ident entries can be legacy cross-references, never V IDs.
        if not stig_id:
            stig_id = next(
                (
                    value
                    for value in identities
                    if re.fullmatch(r"V-\d+", value)
                ),
                "",
            )
        cis_id = ""
        for ref in rule.iter(ns + "reference"):
            value = (ref.text or "").strip()
            href = ref.get("href", "").lower()
            if not stig_id and ("disa" in href or "stig" in href):
                if re.fullmatch(r"V-\d+", value):
                    stig_id = value
            if "cisecurity" in href and (not cis_id or "." in value):
                cis_id = value
        fixes = rule.findall(ns + "fix")
        fixes.sort(key=lambda node: "ansible" not in node.get("system", ""))
        fix_text = next(
            (
                "".join(node.itertext()).strip()
                for node in fixes
                if "".join(node.itertext()).strip()
            ),
            _text(rule, ns + "fixtext"),
        )
        metadata[rule_id] = {
            "title": _text(rule, ns + "title") or rule_id,
            "description": _extract_vuln_discussion(
                _text(rule, ns + "description")
            ),
            "severity": rule.get("severity", "medium"),
            "fix_text": fix_text,
            "check_text": _text(rule, ns + "rationale"),
            "stig_id": stig_id,
            "cis_id": cis_id,
            "cce_id": next(
                (x for x in identities if re.fullmatch(r"CCE-\d+-\d+", x)),
                "",
            ),
            "cci_id": next(
                (x for x in identities if x.startswith("CCI-")), ""
            ),
        }
    return metadata


def _parse_xccdf(filepath, framework, scanner_name):
    root = read_document(filepath)
    benchmarks = [
        node
        for node in root.iter()
        if node.tag
        in {"{" + namespace + "}Benchmark" for namespace in XCCDF_NAMESPACES}
    ]
    if len(benchmarks) != 1:
        raise ValueError("Expected exactly one XCCDF Benchmark")
    benchmark = benchmarks[0]
    ns = "{" + find_ns(benchmark) + "}"
    tests = list(benchmark.iter(ns + "TestResult"))
    if len(tests) != 1:
        raise ValueError("Expected exactly one XCCDF TestResult")
    test = tests[0]
    host = _text(test, ns + "target") or extract_host_from_filename(filepath)
    rule_meta = _rule_metadata(benchmark, ns)
    rows = test.findall(ns + "rule-result")
    seen = set()
    findings = []
    for row in rows:
        rule_id = row.get("idref", "")
        if rule_id not in rule_meta or rule_id in seen:
            raise ValueError("Result rule IDs must be unique and defined")
        seen.add(rule_id)
        raw_status = _text(row, ns + "result").lower()
        if raw_status in SKIP_STATUSES:
            continue
        if raw_status not in STATUS_MAP:
            raise ValueError("Result contains an absent or unsupported status")
        meta = rule_meta[rule_id]
        short_id = re.sub(
            r"^xccdf_org\.ssgproject\.content_rule_", "", rule_id
        )
        if rule_id.startswith("xccdf_mil.disa.stig_rule_"):
            if not meta["stig_id"]:
                raise ValueError("DISA rule has no current vulnerability ID")
            short_id = meta["stig_id"]
        severity = row.get("severity", meta["severity"])
        finding = dict(meta)
        finding.update(
            rule_id=short_id,
            severity=SEVERITY_MAP.get(severity, "medium"),
            status=STATUS_MAP[raw_status],
            host=host,
            scanner=scanner_name,
            evidence={
                "actual_value": raw_status,
                "expected_value": "pass",
                "scanner_rule_id": rule_id,
                "message": f"{meta['title']}: {raw_status}",
            },
            category="",
            aap_impact="unknown",
            aap_impact_reason="No reviewed impact metadata supplied",
            parameters=[],
        )
        findings.append(finding)
    if not rows or not findings:
        raise ValueError("Result contains no selected assessment findings")
    # Prefer scanner completion time; file mtime is a stable fallback for
    # scanners omitting this required XCCDF attribute. Never use 'now'.
    timestamp = test.get("end-time") or test.get("start-time")
    if timestamp:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = datetime.fromtimestamp(
            os.path.getmtime(filepath), timezone.utc
        )
    metadata = {
        "timestamp": parsed.astimezone(timezone.utc).isoformat(),
        "profile_id": benchmark.get("id", ""),
        "framework": (
            "DISA_STIG"
            if any(f["stig_id"] for f in findings)
            else "CIS_BENCHMARK"
            if any(f["cis_id"] for f in findings)
            else "CUSTOM"
        ),
    }
    return host, findings, metadata


def parse_xccdf_results(filepath, framework="auto", scanner_name="openscap"):
    """Parse one result without discarding unchecked or informational rows."""
    host, findings, _metadata = _parse_xccdf(filepath, framework, scanner_name)
    return host, findings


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
    if check_mode:
        return True
    parent = os.path.dirname(os.path.abspath(path))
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


def run_normalize(module):
    """Validate every requested input before publishing any output."""
    try:
        result = _normalize(module)
    except (
        OSError,
        ValueError,
        ET.ParseError,
        BadZipFile,
        RuntimeError,
    ) as exc:
        module.fail_json(msg=f"XCCDF normalization failed: {exc}")
        return
    module.exit_json(**result)


def _normalize(module):
    params = module.params
    sources = params["results_files"]
    if not sources or len(set(map(os.path.realpath, sources))) != len(sources):
        raise ValueError("results_files must be nonempty and unique")
    if params.get("target_host") and len(sources) != 1:
        raise ValueError("target_host requires exactly one result file")
    if params.get("compose_post_body") and not params.get("scan_id"):
        raise ValueError("compose_post_body requires scan_id")
    metadata_map = load_rules_metadata_map(params["rules_metadata_file"])
    findings, scans, hosts = [], [], []
    for source in sources:
        host, rows, metadata = _parse_xccdf(
            source, params["framework"], params["scanner_name"]
        )
        host = params.get("target_host") or host
        if host in hosts:
            raise ValueError("Each result file must identify a distinct host")
        hosts.append(host)
        scans.append(metadata)
        for finding in rows:
            finding["host"] = host
            reviewed = metadata_map.get(
                finding["rule_id"]
            ) or metadata_map.get(finding["stig_id"], {})
            finding.update(reviewed)
        findings.extend(rows)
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
            "profile_name": params["profile_name"] or "XCCDF Compliance Scan",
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
    if any(
        os.path.realpath(path) in set(map(os.path.realpath, sources))
        for path in outputs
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
    rules_metadata_file=dict(type="path", default=""),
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
