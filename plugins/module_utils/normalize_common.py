"""Shared, fail-closed XCCDF to CFF 1.0 normalization.

Adapted from the GPL-3.0 security.compliance_windows prototype,
stevefulme1/compliance-windows at a766ac468022bb2e7c474bb5194e7f8531fe163e.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from datetime import datetime, timezone
import os
import re
import xml.etree.ElementTree as ET
from zipfile import BadZipFile

from ansible_collections.infra.windows_ops.plugins.module_utils import cff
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
    sources = cff.validate_sources(module)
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
    inputs = sources + (
        [params["rules_metadata_file"]]
        if params["rules_metadata_file"] else []
    )
    return cff.publish_findings(module, inputs, hosts, findings, scans)


ARGUMENT_SPEC = dict(
    cff.ARGUMENT_SPEC,
    rules_metadata_file=dict(type="path", default=""),
)
