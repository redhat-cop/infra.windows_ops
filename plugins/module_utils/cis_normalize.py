# GNU General Public License v3.0+
"""Validate source-bound windows_manage_cis reports before CFF publication."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from datetime import datetime, timezone
import json
import os
import re

from ansible_collections.infra.windows_ops.plugins.module_utils import (
    cff as common,
)

try:
    import yaml
except ImportError:
    yaml = None

MAX_JSON_BYTES = 32 * 1024 * 1024
PROFILES = {1: "Level 1 - Member Server", 2: "Level 2 - Member Server"}
BENCHMARK_BUILDS = {"2019": "17763", "2022": "20348", "2025": "26100"}
STATUSES = {
    "PASS": "pass",
    "FAIL": "fail",
    "ERROR": "error",
    "MANUAL": "not_checked",
    "AUDITED": "not_checked",
    "NOT_APPLICABLE": "not_applicable",
    "NOT_CHECKED": "not_checked",
}


def _object(pairs):
    result = {}
    for key, value in pairs:
        if not isinstance(key, str):
            raise ValueError("Document object keys must be strings")
        if key in result:
            raise ValueError("JSON object contains duplicate keys")
        result[key] = value
    return result


def _invalid_constant(_value):
    raise ValueError("JSON must not contain nonfinite numbers")


def _read_input(path):
    with open(path, "rb") as stream:
        raw = stream.read(MAX_JSON_BYTES + 1)
    if len(raw) > MAX_JSON_BYTES:
        raise ValueError("Input exceeds the 32 MiB per-file limit")
    return raw


def _load_json(path):
    # Host reports never accept YAML coercion or a silently overwritten key.
    raw = _read_input(path)
    try:
        value = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=_object,
            parse_constant=_invalid_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid UTF-8 JSON input") from exc
    if not isinstance(value, dict):
        raise ValueError("JSON input must be an object")
    return value


def _load_metadata_file(path):
    if not path.lower().endswith((".yaml", ".yml")):
        return _load_json(path)
    if yaml is None:
        raise ValueError("YAML metadata requires PyYAML")

    class SourceLoader(yaml.SafeLoader):
        """Retain strict keys and reject aliases in source metadata."""

        def construct_mapping(self, node, deep=False):
            return _object(self.construct_pairs(node, deep=deep))

        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise ValueError("Metadata YAML aliases are not supported")
            return super().compose_node(parent, index)

    raw = _read_input(path)
    try:
        value = yaml.load(raw.decode("utf-8-sig"), Loader=SourceLoader)
    except (UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise ValueError("Invalid UTF-8 metadata YAML") from exc
    if not isinstance(value, dict):
        raise ValueError("Metadata must be an object")
    return value


def _text(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a nonempty string")
    return value


def _bool(obj, key):
    value = obj.get(key)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be a boolean")
    return value


def _count(obj, key, expected):
    value = obj.get(key)
    # Classic templating on core 2.18 emits counts as strings. Accept only
    # the exact canonical representation of the independently derived count.
    if isinstance(value, str) and value == str(expected):
        return
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value != expected
    ):
        raise ValueError(f"{key} does not match the source or results")


def _mapping(obj, key):
    if not isinstance(obj.get(key), dict):
        raise ValueError(f"{key} must be an object")
    return obj[key]


def _identity(obj, source=False):
    name = _text(obj, "benchmark" if source else "benchmark_name")
    version = _text(obj, "version" if source else "benchmark_version")
    digest = _text(obj, "pdf_sha256" if source else "source_pdf_sha256")
    if not re.fullmatch(
        r"CIS Microsoft Windows Server (2019|2022|2025) Benchmark", name
    ):
        raise ValueError("Unsupported CIS benchmark identity")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(
            "Benchmark version must have three numeric components"
        )
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Source PDF identity requires a lowercase SHA256")
    return name, version, digest


def _load_metadata(paths):
    if not paths or len(set(map(os.path.realpath, paths))) != len(paths):
        raise ValueError(
            "rules_metadata_files must be nonempty and unique"
        )
    sources = {}
    for path in paths:
        source = _load_metadata_file(path)
        identity = _identity(source, source=True)
        if identity in sources:
            raise ValueError("Duplicate benchmark metadata identity")
        rows = source.get("rules")
        if not isinstance(rows, list) or not rows:
            raise ValueError(
                "Source metadata requires a nonempty rules list"
            )
        rules = {}
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("Each metadata rule must be an object")
            rule_id = _text(row, "rule_id")
            if (
                not re.fullmatch(r"\d+(?:\.\d+)+", rule_id)
                or rule_id in rules
            ):
                raise ValueError(
                    "Source rule IDs must be valid and unique"
                )
            _text(row, "title")
            _text(row, "assessment")
            profiles = row.get("profiles")
            if (
                not isinstance(profiles, list)
                or not profiles
                or any(
                    not isinstance(p, str) or not p.strip()
                    for p in profiles
                )
            ):
                raise ValueError(
                    "Source rule profiles must be nonempty strings"
                )
            sections = _mapping(row, "sections")
            for section in ("Description", "Audit", "Remediation"):
                _text(sections, section)
            rules[rule_id] = row
        _count(source, "source_recommendations", len(rules))
        sources[identity] = rules
    return sources


def _as_text(value):
    return (
        value
        if isinstance(value, str)
        else json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        )
    )


def _finding(row, rule, metadata, level):
    status = _text(row, "status")
    if status not in STATUSES:
        raise ValueError("Unsupported CIS assessment status")
    scored = _bool(row, "scored")
    if scored != (status in {"PASS", "FAIL"}):
        raise ValueError("Scored state contradicts assessment status")
    if scored and metadata["assessment_scope"] != "effective_host_policy":
        raise ValueError(
            "Standalone observations cannot establish compliance"
        )
    if (
        scored
        and row.get("assessment_scope", metadata["assessment_scope"])
        == "standalone_configuration_only"
    ):
        raise ValueError(
            "Standalone rule observations cannot establish compliance"
        )
    if row.get("configuration_status", status) != status and scored:
        raise ValueError(
            "Configuration evidence contradicts scored status"
        )
    if (
        row.get("benchmark_version") != metadata["benchmark_version"]
        or row.get("publisher_profile") != metadata["profile"]
    ):
        raise ValueError(
            "Rule benchmark version/profile contradicts report"
        )
    if " ".join(_text(row, "title").split()) != " ".join(
        rule["title"].split()
    ):
        raise ValueError("Rule title contradicts the bound source")
    for key in ("current_value", "expected_value"):
        if key not in row:
            raise ValueError(f"Assessment evidence requires {key}")
    category = _text(row, "category")
    if not isinstance(row.get("scope_note", ""), str):
        raise ValueError("scope_note must be a string")
    for key in ("manual_remediation", "domain_account_policy_verified"):
        if key in row:
            _bool(row, key)
    sections = rule["sections"]
    finding = dict(
        rule_id=row["rule_id"],
        cis_id=row["rule_id"],
        stig_id="",
        cce_id="",
        cci_id="",
        title=rule["title"],
        description=sections["Description"],
        check_text=sections["Audit"],
        fix_text=sections["Remediation"],
        category=category,
        status=STATUSES[status],
        severity="medium",
        severity_source="Default; CIS does not supply a severity rating",
        host=metadata["target_host"],
        scanner="infra.windows_ops.windows_manage_cis",
        benchmark_name=metadata["benchmark_name"],
        benchmark_version=metadata["benchmark_version"],
        source_pdf_sha256=metadata["source_pdf_sha256"],
        cis_level=level,
        scored=scored,
        # Retain recommendation level separately: an L2 run also includes L1.
        recommendation_level=1 if PROFILES[1] in rule["profiles"] else 2,
        publisher_assessment=rule.get("assessment", "unknown"),
        aap_impact="unknown",
        aap_impact_reason="No reviewed impact metadata supplied",
        parameters=[],
        evidence=dict(
            actual_value=_as_text(row["current_value"]),
            expected_value=_as_text(row["expected_value"]),
            scanner_rule_id=row["rule_id"],
            source_status=status,
            message=row.get("scope_note", ""),
        ),
    )
    # Preserve assessment limits; configuration PASS is never normalized PASS
    # when the role emits AUDITED. Do not copy arbitrary input into CFF keys.
    for key in (
        "configuration_status",
        "assessment_scope",
        "manual_remediation",
        "scope_note",
        "domain_account_policy_verified",
        "implementation_status",
    ):
        if key in row:
            finding["evidence"][key] = row[key]
    return finding


def _parse_report(path, sources, requested_level):
    report = _load_json(path)
    metadata = _mapping(report, "report_metadata")
    identity = _identity(metadata)
    if identity not in sources:
        raise ValueError(
            "No exact benchmark/version/SHA256 metadata match"
        )
    rules = sources[identity]
    expected_build = BENCHMARK_BUILDS[identity[0].split()[4]]
    target_build = _text(metadata, "target_build")
    if target_build != expected_build:
        raise ValueError(
            "target_build contradicts the benchmark identity"
        )
    profile = _text(metadata, "profile")
    if profile not in PROFILES.values():
        raise ValueError(
            "Only Level 1/2 Member Server profiles are supported"
        )
    level = next(k for k, v in PROFILES.items() if v == profile)
    if requested_level is not None and level != requested_level:
        raise ValueError("Report does not match the requested cis_level")
    host = _text(metadata, "target_host")
    timestamp = datetime.fromisoformat(
        _text(metadata, "execution_start").replace("Z", "+00:00")
    )
    if timestamp.tzinfo is None:
        raise ValueError("execution_start must include a timezone")
    scope = _text(metadata, "assessment_scope")
    if scope not in {
        "effective_host_policy",
        "standalone_configuration_only",
    }:
        raise ValueError("Unsupported assessment_scope")
    coverage = _mapping(report, "coverage")
    if _bool(coverage, "member_server") != (
        scope == "effective_host_policy"
    ):
        raise ValueError(
            "Member Server context contradicts assessment scope"
        )
    selected = report.get("control_results")
    if not isinstance(selected, list) or not selected:
        raise ValueError("Report must contain nonempty control_results")
    profiles = {PROFILES[1], PROFILES[level]}
    eligible = {
        key
        for key, row in rules.items()
        if profiles.intersection(row["profiles"])
    }
    seen, findings = set(), []
    for row in selected:
        if not isinstance(row, dict):
            raise ValueError("Each control result must be an object")
        key = _text(row, "rule_id")
        if key not in eligible or key in seen:
            raise ValueError(
                "Result rule IDs must be unique and in the selected "
                "source profile"
            )
        seen.add(key)
        findings.append(_finding(row, rules[key], metadata, level))
    for key, expected in (
        ("source_recommendations", len(rules)),
        ("profile_recommendations", len(eligible)),
        ("selected_recommendations", len(findings)),
    ):
        _count(coverage, key, expected)
        coverage[key] = expected
    if _bool(coverage, "complete_profile_selected") != (seen == eligible):
        raise ValueError(
            "Complete-profile claim contradicts selected results"
        )
    summary = _mapping(report, "compliance_summary")
    _count(summary, "total_controls", len(findings))
    for source_key, normalized in (
        ("passed_controls", "pass"),
        ("failed_controls", "fail"),
    ):
        _count(
            summary,
            source_key,
            sum(f["status"] == normalized for f in findings),
        )
    scan = {
        "timestamp": timestamp.astimezone(timezone.utc).isoformat(),
        "profile_id": (
            f"cis_windows_{identity[0].split()[4]}_l{level}_v{identity[1]}"
        ),
        "framework": "CIS_BENCHMARK",
        "host": host,
        "benchmark_name": identity[0],
        "benchmark_version": identity[1],
        "source_pdf_sha256": identity[2],
        "cis_level": level,
        "publisher_profile": profile,
        "coverage": coverage,
        "assessment_scope": scope,
        "execution_id": _text(metadata, "execution_id"),
        "timestamp_source": "role execution_start",
    }
    for key in (
        "execution_mode",
        "check_mode",
        "domain_account_policy_verified",
        "target_system",
        "target_build",
    ):
        if key in metadata:
            scan[key] = metadata[key]
    return host, findings, scan


def normalize(module):
    """Read host reports individually and publish only after all validate."""
    params = module.params
    paths = common.validate_sources(module)
    sources = _load_metadata(params["rules_metadata_files"])
    findings, hosts, scans = [], [], []
    for path in paths:
        host, rows, scan = _parse_report(
            path, sources, params.get("cis_level")
        )
        if params.get("target_host") and params["target_host"] != host:
            raise ValueError("target_host contradicts report identity")
        if host.casefold() in {h.casefold() for h in hosts}:
            raise ValueError(
                "Each result file must identify a distinct host"
            )
        if scans and scan["cis_level"] != scans[0]["cis_level"]:
            raise ValueError("Do not mix CIS levels in one scan")
        hosts.append(host)
        findings.extend(rows)
        scans.append(scan)
    if (
        not params.get("profile_id")
        and len({scan["profile_id"] for scan in scans}) > 1
    ):
        params["profile_id"] = f"cis_windows_l{scans[0]['cis_level']}"
    # Force source identity; callers cannot relabel role findings as CIS-CAT
    # or claim certification through this adapter.
    params.update(
        framework="CIS",
        scanner_name="infra.windows_ops.windows_manage_cis",
        certification_status="uncertified",
        certification_authority="",
    )
    return common.publish_findings(
        module,
        paths + params["rules_metadata_files"],
        hosts,
        findings,
        scans,
        default_profile_name=PROFILES[scans[0]["cis_level"]],
        source_reports=True,
    )


def run_normalize(module):
    """Use the standard Ansible failure interface without logging evidence."""
    try:
        result = normalize(module)
    except (OSError, ValueError, RuntimeError, RecursionError) as exc:
        module.fail_json(msg=f"CIS normalization failed: {exc}")
        return
    module.exit_json(**result)


ARGUMENT_SPEC = {
    key: value
    for key, value in common.ARGUMENT_SPEC.items()
    if key
    not in {
        "framework",
        "scanner_name",
        "certification_status",
        "certification_authority",
    }
}
ARGUMENT_SPEC.update(
    scanner_tier=dict(type="int", default=1, choices=[1, 2, 3]),
    rules_metadata_files=dict(type="list", elements="path", required=True),
    cis_level=dict(type="int", choices=[1, 2]),
)
