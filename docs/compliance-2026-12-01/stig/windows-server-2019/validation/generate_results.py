"""Build source-bound Windows Server 2019 coverage and procedure tables.

This reports implementation and evidence separately. A handler file, manual
procedure, or standalone N/A never establishes full rule qualification.
"""

import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

import yaml

parser = argparse.ArgumentParser()
parser.add_argument("root", type=Path)
parser.add_argument(
    "--baseline", default="2800db22405417327bdcb40ef0d17ca15ed62756"
)
parser.add_argument("--audit", type=Path)
args = parser.parse_args()
root = args.root.resolve()
out = root / "docs/compliance-2026-12-01/stig/windows-server-2019/validation"
role = root / "roles/windows_manage_stig"
current = yaml.safe_load((role / "vars/stig_2019_v3r9.yml").read_text())
rules = current["windows_manage_stig_2019_catalog"]
metadata = current["windows_manage_stig_benchmark_metadata"]
base = yaml.safe_load(
    subprocess.check_output(
        [
            "git",
            "show",
            (f"{args.baseline}:roles/windows_manage_stig/vars/"
             "stig_2019_v3r9.yml"),
        ],
        cwd=root,
    )
)
baseline = {r["stig_id"]: r for r in base["windows_manage_stig_2019_catalog"]}
xml = gzip.decompress(
    (
        root
        / "tests/integration/targets/windows_ops_test_windows_manage_stig"
        / "files/2019/U_MS_Windows_Server_2019_STIG_V3R9_Manual-xccdf.xml.gz"
    ).read_bytes()
)
assert hashlib.sha256(xml).hexdigest() == metadata["source_sha256"]
document = ET.fromstring(xml)
ns = {"x": document.tag.split("}")[0][1:]}
official = {
    g.attrib["id"]: g.find("x:Rule", ns)
    for g in document.findall("x:Group", ns)
}
assert len(official) == len(rules) == len(baseline) == 282
assert set(official) == set(baseline) == {r["stig_id"] for r in rules}
for r in rules:
    for field in [
        "rule_id",
        "rule_version",
        "title",
        "severity",
        "cci",
        "check",
        "fix",
        "check_reference",
        "fix_reference",
    ]:
        assert r[field] == baseline[r["stig_id"]][field], (r["stig_id"], field)

partial = {
    "V-205852": (
        "Privileged local-volume certificate-file scanning and hash-bound"
        " removals exist; inaccessible roots, unresolved links and unsupported"
        " volume access remain open. Remote links are never followed with the"
        " privileged token."
    ),
    "V-271429": (
        "The literal 2019 registry-enablement check is implemented; effective"
        " KDC policy, approved mapping definitions and target ADMX/domain"
        " behavior need PKI review and domain qualification. This does not"
        " certify end-to-end certificate authentication."
    ),
    "V-205657": (
        "Local administrator rotation exists; domain LAPS/secret-management"
        " ownership and dependent services require a chosen integration."
    ),
    "V-205661": (
        "Local application-password rotation exists; domain accounts and"
        " dependent-service credential updates need an approved orchestration"
        " plan."
    ),
    "V-205847": (
        "Local annual/departure-event rotation exists; domain accounts,"
        " departure-event authority and service dependencies need an approved"
        " plan."
    ),
    "V-205844": (
        "Account creation/mapping is implemented; owner attestation and"
        " correction of existing privileged ordinary identities still require"
        " review."
    ),
    "V-205846": (
        "Backup/ordinary identity separation is implemented for approved"
        " mappings; existing privileged ordinary memberships and domain"
        " variants require review."
    ),
    "V-205845": (
        "Application enforcement can be configured; policy issuance and actual"
        " administrator usage remain an organizational review."
    ),
    "V-205849": (
        "Servicing checks and supported updates exist; an unsupported release"
        " requires a separately approved upgrade/migration workflow."
    ),
    "V-205663": (
        "Approved nonboot FAT/FAT32 conversion exists; other filesystems and"
        " boot-volume migration need a recovery/migration plan."
    ),
    "V-205727": (
        "BitLocker backend exists for supported volumes with approved recovery"
        " escrow; other encryption products/volume types need a selected"
        " backend."
    ),
    "V-205829": (
        "SMB encryption backend exists; TLS/VPN/IPsec and non-SMB data paths"
        " need a chosen integration and transfer validation."
    ),
    "V-205856": (
        "Identity-bound Redfish backend exists for supported boot layouts; VM"
        " firmware and MBR-to-GPT/boot migration need a platform workflow."
    ),
    "V-205857": (
        "Identity-bound Redfish backend exists; VM Secure Boot, key enrollment"
        " and provider-specific settings need a platform workflow."
    ),
    "V-205799": (
        "Standalone HTTPS archive backend exists; destination, credentials,"
        " access policy, restore test and other transports need approval."
    ),
    "V-205843": (
        "Standalone weekly HTTPS offload exists; interconnected real-time"
        " forwarding requires a selected collector/backend."
    ),
    "V-205649": (
        "Pinned certificate imports and dual-context FBCA execution exist;"
        " approved signed artifacts and target-profile validation are"
        " required."
    ),
    "V-205650": (
        "Pinned certificate imports and dual-context FBCA execution exist;"
        " approved signed artifacts and target-profile validation are"
        " required."
    ),
    "V-205854": (
        "Installed FTP ACL/backend exists; UNC/reparse-path storage variants"
        " need an approved backend and test."
    ),
    "V-205803": (
        "Scheduled file-integrity monitoring backend exists; approved scope,"
        " baseline ownership and equivalence to the required monitoring must"
        " be reviewed."
    ),
    "V-205851": (
        "Approved agent deployment/service checks exist; product selection and"
        " independent proof of HIDS/HIPS function need an integration."
    ),
}
for vid in ["V-205702", "V-205703", "V-205704", "V-205705", "V-205706"]:
    partial[vid] = (
        "Existing-template Kerberos GPO automation exists; empty-template"
        " bootstrap, RODC routing, replication and native domain qualification"
        " remain pending."
    )

manual = {
    "V-205645": (
        "PKI enrollment",
        (
            "PKI owner selects the approved DC certificate template/enrollment"
            " path and supplies the certificate with protected key access."
            " Enrollment can be automated after that integration is selected;"
            " it is not inherently manual."
        ),
    ),
    "V-205646": (
        "Approved issuing authority",
        (
            "PKI owner identifies the DOD PKI/approved ECA chain and"
            " certificate in actual use. Component-CIO authorization alone"
            " remains a CAT II finding under this source. Issuer display names"
            " alone cannot prove trust."
        ),
    ),
    "V-205695": (
        "DC role/application ownership",
        (
            "Directory owner reviews installed roles and software, identifies"
            " necessary dependencies and approves migration/removal of"
            " unrelated workloads. Do not infer application necessity or"
            " remove a role from an unreviewed list."
        ),
    ),
    "V-205723": (
        "DC storage migration",
        (
            "Storage/directory owners choose the destination partition and"
            " approve backup, migration, share/NTFS ACL preservation and"
            " recovery. Include organization-created hidden shares; only"
            " genuine system shares are exempt."
        ),
    ),
    "V-205818": (
        "External Type 1 cryptography",
        (
            "Security/network owners establish DC and transit-network"
            " classification and select/verify the NSA-approved Type 1"
            " equipment where required. Windows TLS, SMB encryption or"
            " BitLocker cannot substitute for Type 1 approval."
        ),
    ),
    "V-205877": (
        "Two-stage krbtgt rotation",
        (
            "Directory owner approves a tested writable-DC workflow with"
            " replication-health checks, first reset, confirmed"
            " replication/ticket timing, second reset and validation. Never"
            " infer completion from one PasswordLastSet update or two"
            " immediate resets."
        ),
    ),
}
automation_ids = set(
    yaml.safe_load((role / "vars/automation_2019.yml").read_text())[
        "windows_manage_stig__2019_automation_ids"
    ]
)
audit = {}
if args.audit:
    audit_data = json.loads(args.audit.read_text())
    assert audit_data["version"] == "V3R9"
    audit = {r["stig_id"]: r for r in audit_data["results"]}
    assert set(audit) == set(official)


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


rows = []
procedures = [
    "# Windows Server 2019 V3R9 manual configuration and verification",
    "",
    (
        "These are the exact official check and fix instructions for all 282"
        " rules, with implementation limits recorded separately. A manual"
        " procedure is not proof of compliance or proof that automation is"
        " impossible."
    ),
    "",
    (
        f"Source XML SHA-256: `{metadata['source_sha256']}`. [Official DISA"
        f" archive]({metadata['source_url']})."
    ),
    "",
    (
        "Apply only the requirements for the actual host role, installation,"
        " classification and documented source exceptions. Record the"
        " operator, change/evidence reference, observed result and independent"
        " read-back. Do not mark a control PASS solely because this document"
        " exists."
    ),
    "",
]
for r in rules:
    vid = r["stig_id"]
    path_present = r["kind"] != "manual"
    path = (
        f"roles/windows_manage_stig/tasks/2019/checks/{r['kind']}.yml"
        if path_present
        else ""
    )
    if path_present:
        assert (root / path).is_file(), vid
    explicit_domain = r["applies_to"] == "dc" or r["domain_only"]
    mixed_domain = bool(
        re.search(
            r"\bdomain controllers?\b|\bdomain[- ]joined\b|\bdomain"
            r" members?\b|\bdomain accounts?\b|\bactive"
            r" directory\b|\bkerberos\b|\bDomain Admins\b|\bEnterprise"
            r" Admins\b",
            r["check"] + "\n" + r["fix"],
            re.I,
        )
    ) or r["kind"] in ["identity_2019", "passwords_2019", "firewall"]
    policy_context = r["kind"] in [
        "registry",
        "account_policy",
        "audit_policy",
        "user_right",
    ]
    domain = explicit_domain or mixed_domain or policy_context
    environment_review = any(
        setting.get("name") == "LegalNoticeCaption"
        or "security_log_size_kb" in str(setting.get("data", ""))
        for setting in r.get("settings", [])
    )
    decision = (
        vid in manual
        or vid in partial
        or vid in automation_ids
        or environment_review
        or r["requires_disruption_approval"]
    )
    limitation = (
        manual[vid][1]
        if vid in manual
        else partial.get(
            vid,
            (
                "Supply reviewed typed configuration/evidence for this"
                " source-specific backend; do not use placeholders as"
                " compliance evidence."
                if vid in automation_ids
                else (
                    "Approve a deployment window and verify management access"
                    " before enabling this guarded control; native and domain"
                    " qualification remain separate requirements."
                    if r["requires_disruption_approval"]
                    else (
                        "Native handler exists; source variants and mutation"
                        " behavior require matching execution evidence."
                    )
                )
            ),
        )
    )
    row = {
        "stig_id": vid,
        "rule_id": r["rule_id"],
        "rule_version": r["rule_version"],
        "title": r["title"],
        "severity": r["severity"],
        "source_sha256": metadata["source_sha256"],
        "baseline_kind": baseline[vid]["kind"],
        "automation_kind": r["kind"],
        "automation_path_present": path_present,
        "automation_path": path,
        "automation_complete": False,
        "automation_scope": (
            "PARTIAL_BACKEND"
            if vid in partial
            else (
                "DOMAIN_PROCEDURE"
                if vid in manual
                else (
                    "CONFIGURABLE_BACKEND"
                    if vid in automation_ids
                    else "NATIVE_HANDLER"
                )
            )
        ),
        "manual_documented": True,
        "manual_procedure": f"manual-configuration.md#{vid.lower()}",
        "domain_related": bool(domain),
        "explicit_domain_requirement": bool(explicit_domain),
        "domain_context": (
            "DC_ONLY"
            if r["applies_to"] == "dc"
            else (
                "DOMAIN_REQUIRED"
                if r["domain_only"]
                else (
                    "SOURCE_OR_BACKEND_VARIANT"
                    if mixed_domain
                    else "GPO_ENFORCEMENT" if policy_context else "STANDALONE"
                )
            )
        ),
        "domain_validation": (
            "PENDING_FIXTURE" if domain else "NOT_REQUIRED_FOR_STANDALONE"
        ),
        "deployment_approval_required": r["requires_disruption_approval"],
        "decision_required": decision,
        "decision": limitation,
        "validation_status": "CONTROLLER_VALIDATED_NATIVE_PENDING",
        "evidence": ["VALIDATION.md#controller-validation"],
        "main_server_outcome": (
            audit.get(vid, {}).get("status", "PENDING_READ_ONLY_AUDIT")
        ),
        "current_server_outcome": "BLOCKED_UNREACHABLE",
        "source_check": r["check"],
        "source_fix": r["fix"],
    }
    rows.append(row)
    procedures += [
        f'<a id="{vid.lower()}"></a>',
        f"## {vid} — {r['title']}",
        "",
        (
            f"Source rule: `{r['rule_id']}` / `{r['rule_version']}`; severity:"
            f" {r['severity']}."
        ),
        "",
        f"Implementation: `{r['kind']}`. {limitation}",
        "",
    ]
    if domain:
        procedures += [
            (
                "Domain evidence: **PENDING FIXTURE**. The available"
                " standalone host cannot validate this domain/DC or"
                " winning-domain-GPO behavior. For machine policies, configure"
                " the approved winning domain GPO and verify effective values"
                " after policy refresh; a local registry/template write alone"
                " does not qualify GPO persistence. Obtain the correct"
                " disposable 2019 member/DC context; retain read-back,"
                " check-mode, idempotence, replication/ownership evidence and"
                " recovery results before closure."
            ),
            "",
        ]
    if vid == "V-205877":
        procedures += [
            (
                "Manual sequence: confirm writable-DC ownership and healthy"
                " replication; record the existing PasswordLastSet and"
                " incident/change context; use a reviewed Microsoft-supported"
                " reset procedure; verify first-reset replication on all"
                " applicable DCs; observe the approved ticket/replication"
                " interval; perform the second reset; independently verify"
                " replication and authentication. RODC krbtgt accounts need"
                " their own approved procedure. Record both reset events. No"
                " domain reset is executed by this collection until the"
                " integration and fixtures are approved."
            ),
            "",
        ]
    procedures += [
        "### Official check",
        "",
        "````text",
        r["check"],
        "````",
        "",
        "### Official fix",
        "",
        "````text",
        r["fix"],
        "````",
        "",
        (
            "Evidence to retain: observed configuration before/after, the"
            " independent read-back result, source applicability/exception"
            " justification, and the change/approval reference. Missing"
            " external inputs or unavailable domain fixtures remain open; they"
            " are not passes."
        ),
        "",
    ]

summary = {
    "official_rules": len(rules),
    "source_identity_parity": True,
    "rule_accounting_percent": 100.0,
    "rules_with_documented_treatment": len(rows),
    "rules_with_automation_path": sum(
        r["automation_path_present"] for r in rows
    ),
    "explicit_domain_requirements": sum(
        r["explicit_domain_requirement"] for r in rows
    ),
    "rules_with_partial_backend": sum(
        r["automation_scope"] == "PARTIAL_BACKEND" for r in rows
    ),
    "rules_with_manual_domain_procedure_only": sum(
        not r["automation_path_present"] for r in rows
    ),
    "manual_procedures": len(rows),
    "domain_or_gpo_contexts_awaiting_fixture": sum(
        r["domain_related"] for r in rows
    ),
    "rules_awaiting_inputs_or_decision": sum(
        r["decision_required"] for r in rows
    ),
    "main_audit_outcomes": dict(Counter(r["status"] for r in audit.values())),
    "current_native_validation": "BLOCKED_UNREACHABLE",
    "fully_qualified_rules": 0,
    "note": (
        "100% rule accounting is not 100% automated remediation, qualification"
        " or server compliance. Every open implementation/backend/context item"
        " is retained below."
    ),
    "main_baseline": {
        "commit": args.baseline,
        "kinds": dict(Counter(r["kind"] for r in baseline.values())),
        "dc_dispatch_blocked": 44,
        "missing_manual_document": (
            "roles/windows_manage_stig/MANUAL_CONTROLS.md"
        ),
    },
}
result = {
    "os": "2019",
    "benchmark": "V3R9",
    "verified_date": "2026-12-09",
    "source": metadata,
    "summary": summary,
    "rules": rows,
}
out.mkdir(parents=True, exist_ok=True)
(out / "results.json").write_text(json.dumps(result, indent=2) + "\n")
(out / "manual-configuration.md").write_text("\n".join(procedures) + "\n")
lines = [
    "# Windows Server 2019 STIG validation results",
    "",
    (
        "**Source match: 282/282 rules. Treatment accounting: 100%. Full"
        " automation/validation: NOT YET COMPLETE.**"
    ),
    "",
    (
        f"Latest-main baseline: `{args.baseline}`. Official V3R9 XML SHA-256:"
        f" `{metadata['source_sha256']}`. Verified 2026-12-09 against a fresh"
        " DISA download and the shipped independent XML fixture."
    ),
    "",
    (
        "The current official publication is the sunset V3R9 release. Rule IDs"
        " are compared as an exact source set; the numeric prefix of a"
        " vulnerability ID does not identify its OS."
    ),
    "",
    "| Measure | Count |",
    "| --- | ---: |",
]
for key in [
    "official_rules",
    "rules_with_documented_treatment",
    "rules_with_automation_path",
    "rules_with_partial_backend",
    "rules_with_manual_domain_procedure_only",
    "domain_or_gpo_contexts_awaiting_fixture",
    "rules_awaiting_inputs_or_decision",
    "fully_qualified_rules",
]:
    lines.append(f"| {key.replace('_', ' ')} | {summary[key]} |")
lines += [
    "",
    summary["note"],
    "",
    (
        "Fresh main audit: "
        + ", ".join(
            f"{count} {status}"
            for status, count in sorted(summary["main_audit_outcomes"].items())
        )
        + ". Native validation of the changed payload is blocked by an"
        " unreachable 2019 VM. See [findings](FINDINGS.md) and [executed"
        " validation](VALIDATION.md)."
    ),
    "",
    (
        "A checked code/documentation box means the path/procedure exists. It"
        " does not mark that rule compliant. `PENDING_FIXTURE` on a standalone"
        " N/A rule still requires domain validation."
    ),
    "",
    (
        "[Manual procedures](manual-configuration.md) ·"
        " [Decisions](decisions.md) · [Domain controls](domain-validation.md)"
        " · [Machine-readable rows](results.json)"
    ),
    "",
    (
        "| Rule | Name | Automation path | Manual procedure | Domain test |"
        " Main audit | Current audit | Qualification |"
    ),
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
]
for row in rows:
    automatic = (
        "[x] " + row["automation_kind"]
        if row["automation_path_present"]
        else "[ ] domain procedure only"
    )
    lines.append(
        f"| {row['stig_id']} | {cell(row['title'])} | {automatic} | [x]"
        f" [check/fix]({row['manual_procedure']}) | {row['domain_validation']}"
        f" | {row['main_server_outcome']} | {row['current_server_outcome']} |"
        f" [ ] {row['automation_scope']} |"
    )
(out / "RESULTS.md").write_text("\n".join(lines) + "\n")
for filename, title, selected in [
    (
        "decisions.md",
        "Windows Server 2019 decisions and unresolved integrations",
        [r for r in rows if r["decision_required"]],
    ),
    (
        "domain-validation.md",
        "Windows Server 2019 domain/member/DC validation",
        [r for r in rows if r["domain_related"]],
    ),
]:
    text = [
        f"# {title}",
        "",
        (
            "These rows are open. Domain procedures are documented because the"
            " approved fixture remains standalone. An available handler does"
            " not prove that its domain, provider or migration variants have"
            " been tested. Do not promote/join the standalone fixture as part"
            " of this work."
        ),
        "",
        (
            "| Done | Rule | Name | Code | Required decision or procedure |"
            " Test status |"
        ),
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in selected:
        test_status = (
            row["domain_validation"]
            if row["domain_related"]
            else row["validation_status"]
        )
        text.append(
            f"| [ ] | [{row['stig_id']}]({row['manual_procedure']}) |"
            f" {cell(row['title'])} | {row['automation_kind']} |"
            f" {cell(row['decision'])} |"
            f" {test_status} |"
        )
    (out / filename).write_text("\n".join(text) + "\n")
(out / "source.json").write_text(
    json.dumps(
        {
            "official_url": metadata["source_url"],
            "listing": "https://www.cyber.mil/stigs/sunset-products",
            "benchmark": "V3R9",
            "rules": 282,
            "xml_sha256": metadata["source_sha256"],
            "fresh_archive_sha256": (
                "b8b1ab26fcf08ddfe99cc1e5faece46387"
                "70c7236ae69b860336ca9e217c5812"
            ),
            "checked_date": "2026-12-09",
            "matches_main_fixture": True,
        },
        indent=2,
    )
    + "\n"
)
print(json.dumps(summary, indent=2))
