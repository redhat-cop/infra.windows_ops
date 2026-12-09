windows_manage_stig
===================

A role to enforce DISA STIG (Security Technical Implementation Guide) compliance controls for Windows Server with automated hardening, security validation, and comprehensive audit reporting. Supports Windows Server 2019, 2022, and 2025 with source-specific rule catalogs.

Requirements
------------

* Windows Server 2019, 2022, or 2025
* PowerShell 5.1 or higher
* Administrative privileges on target systems
* Collection dependencies (see `galaxy.yml` and `meta/runtime.yml` for version requirements)

**Supported STIG Versions:**
* Windows Server 2019: V3R9 (282 source rules; DISA sunset publication)
* Windows Server 2022: V2R11 (277 canonical source rules)
* Windows Server 2025: V1R4 (291 canonical source rules)

Role Variables
--------------

### Execution Controls

* **windows_manage_stig_generate_report**: Enable/disable compliance report generation. Default: **true**
* Reports for the canonical 2019/2022/2025 workflows are written as JSON and HTML when reporting is enabled.
* **windows_manage_stig_report_output_dir**: Report directory. Default: **C:\temp\stig_compliance_report**
* **windows_manage_stig_fail_on_non_compliance**: Fail playbook if compliance threshold not met. Default: **false**
* **windows_manage_stig_compliance_threshold**: Minimum compliance percentage required. Default: **95**

### Benchmark Configuration

* **windows_manage_stig_benchmark_version**: DISA STIG version. Default: **V2R11** for Windows Server 2022; automatically loaded by OS
* **windows_manage_stig_profile**: STIG compliance profile. Default: **STIG**
* **windows_manage_stig_skip_rules**: List of STIG rule IDs to skip (e.g., ["V-254238", "V-254292"]). Default: **[]**
* **windows_manage_stig_only_rules**: List of specific STIG rule IDs to run (empty = run all). Default: **[]**

### Policy Controls (STIG Defaults)

* **windows_manage_stig_password_history_size**: Enforce password history. Default: **24**
* **windows_manage_stig_maximum_password_age**: Maximum password age in days. Default: **180 for 2022 V2R11 and 2025 V1R4; 60 for 2019**
* **windows_manage_stig_minimum_password_age**: Minimum password age in days. Default: **1**
* **windows_manage_stig_minimum_password_length**: Minimum password length for the 2019/2022 source controls. Default: **14**. V1R4 has no corresponding 2025 AC-000070 rule; this input does not create one.
* **windows_manage_stig_password_complexity_enabled**: Require complex passwords. Default: **true**
* **windows_manage_stig_account_lockout_threshold**: Failed login attempts before lockout. Default: **3**
* **windows_manage_stig_account_lockout_duration**: Account lockout duration in minutes. Default: **15**

### Category Controls

* **windows_manage_stig_categories**: List of STIG control categories to execute. Default includes:
  - account_policies (Password and lockout policies)
  - audit_policies (Audit configuration)
  - user_rights (User rights and privileges)
  - security_options (Security policy settings)
  - registry_settings (Registry-based controls)
  - system_services (Windows service hardening)
  - manual_controls (Source instructions and unresolved manual evidence)

### Windows Server 2025 V1R4

The 2025 workflow uses an independent 291-rule V1R4 catalog. Each selected
finding retains exact source identity, severity, CCI, check/fix instructions,
references and SHA-256 provenance. Native server product type and build select
2019 (17763), 2022 (20348) or 2025 (26100); client Windows and unknown build
families fail before security remediation. Marketing product names do not
select a catalog.

V1R4 permits telemetry values 0 or 1 and Delivery Optimization values 0, 1, 2,
99 or 100; value 3 fails. The administrator UAC prompt permits 1 or 2;
valid existing alternatives are preserved. Maximum password age is 180 days. There is no
AC-000070 minimum-length control in this source. Its FIPS rule has no SharePoint
exemption. The updated DC LDAP requirement is retained for manual review on DCs
and is not applicable on member/standalone servers. Source reconciliation does
not establish compliance or executable SCC benchmark qualification.

The versioned options below use the same evidence and safety semantics as 2019:

| Purpose | Windows Server 2025 options |
| --- | --- |
| Read-only assessment | `windows_manage_stig_2025_audit_only: true` |
| Potential disruption | `windows_manage_stig_2025_allow_disruptive: false` by default |
| Measured one-week retention | `windows_manage_stig_2025_security_log_size_kb` and `windows_manage_stig_2025_security_log_sizing_evidence`; zero retains MANUAL |
| Direct audit-server forwarding | `windows_manage_stig_2025_direct_audit_forwarding` and `windows_manage_stig_2025_forwarding_evidence` |
| Documented FTP requirement | `windows_manage_stig_2025_ftp_required` and `windows_manage_stig_2025_ftp_approval` |
| Approved full banner | `windows_manage_stig_2025_legal_notice_text` |
| Evidence and explicit manual review | `windows_manage_stig_2025_manual_evidence` and `windows_manage_stig_2025_manual_review_rules` |

Evidence notes never automatically grant PASS. The common SharePoint inputs do
not exempt the 2025 FIPS rule. PowerShell transcription remains MANUAL because
its output directory and existing log ACLs must be reviewed along with the
enable bit. Patch timeliness, approved hardware and supported servicing require
independent evidence. A build number alone cannot pass those controls.

Wi-Fi adapter and Bluetooth service-start checks read native state and report
PASS/FAIL without changing adapters or services. OpenSSH checks query both
Windows capabilities and the `sshd` service. All 11 source rules are
NOT_APPLICABLE only when neither capability is installed and the service is
absent. When present, the running-service rule is assessed; the other ten
configuration, banner, MFA and key/config ACL rules remain MANUAL. No SSH
service or file is changed. A missing PNRP feature is accepted only for its
2025 prohibition, after a successful native query; unknown feature queries
still produce ERROR.

```yaml
- name: Assess Windows Server 2025 without security changes
  ansible.builtin.include_role:
    name: infra.windows_ops.windows_manage_stig
  vars:
    windows_manage_stig_2025_audit_only: true
```

Run the controller suite with `ansible-test integration
windows_ops_test_stig_2025_catalog --docker default`. Against an approved
disposable Server 2025 fixture, run:

```bash
ansible-test windows-integration windows_ops_test_windows_manage_stig \
  --inventory /absolute/path/to/tests/integration/inventory.winrm --docker default
```

Without tags, this runs the complete check-mode assessment, reports, security
snapshot immutability and selected registry/account/audit/indefinite-lockout
apply/read-back/idempotence/restoration cases. Use `--tags stig_2025_focused`
for selected mutations, `--tags stig_2025_lockout` for the lockout sentinel,
`--tags stig_2025_assessment` for 14 read-only Wi-Fi/Bluetooth/PNRP/OpenSSH checks,
`--tags stig_2025_runtime` for actual runtime API contracts plus controlled
Device Guard and Wi-Fi producer fixtures,
`--tags stig_2025_allowed_alternative` for the restored Desktop Experience UAC
alternative fixture, or
`--tags stig_report_fixture` for synthetic unresolved report outcomes. Shared
handler and selected native tests do not qualify every rule variant, domain/Core,
classification, disruptive control or complete ANSTRAT workflow.

### Windows Server 2022 V2R11

The 2022 workflow uses its own complete 277-rule DISA V2R11 catalog and the
shared canonical execution helpers. Every finding retains the exact 2022
rule revision, severity, CCI, check/fix text and references, benchmark and source
hash. Source inventory counts are separate from applicable or automated coverage.

Previous 2022 releases assigned some IDs to unrelated settings and emitted
custom/suffixed IDs. Review existing selectors against V2R11 canonical V-IDs.
Unknown and noncanonical selections fail validation; no sequence-based aliases
are applied. The old custom DoH/SMB-QUIC/TLS/LAPS extra-hardening path is outside
the official 2022 workflow. Edition/build-dependent capability flags are null
until independently qualified; they do not establish compliance outcomes.

Account lockout duration `0` requests administrator unlock. Windows security
templates store that value as `-1` ([MS-GPSB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/2cd39c97-97cd-4859-a7b4-1229dad5f53d));
the role translates the requested value and recognizes existing indefinite
lockout without repeated changes.

V2R11 permits a maximum password age of 180 days. The default is 180 on 2022;
explicit stricter overrides remain supported. The telemetry rule permits DWORD
values 1 or 3. Delivery Optimization permits 0, 1, 2 or 99; Internet mode 3
fails. The administrator UAC prompt permits 1 or 2; valid existing alternatives
are preserved. Transcription remains MANUAL pending enablement, output-directory and
existing-log ACL review; its enable bit alone cannot establish PASS. The old
separate banner-caption requirement is absent; the
source-prescribed full banner body remains required.

The 2022 options mirror the versioned 2019 controls below:

| Purpose | Windows Server 2022 options |
| --- | --- |
| Read-only assessment | `windows_manage_stig_2022_audit_only: true` |
| Potential disruption | `windows_manage_stig_2022_allow_disruptive: false` by default |
| Measured one-week retention | `windows_manage_stig_2022_security_log_size_kb` and `windows_manage_stig_2022_security_log_sizing_evidence`; zero retains MANUAL |
| Direct audit-server forwarding | `windows_manage_stig_2022_direct_audit_forwarding` and `windows_manage_stig_2022_forwarding_evidence` |
| Documented FTP requirement | `windows_manage_stig_2022_ftp_required` and `windows_manage_stig_2022_ftp_approval` |
| SharePoint applicability | `windows_manage_stig_2022_sharepoint_host` and `windows_manage_stig_2022_sharepoint_evidence` |
| Approved full banner | `windows_manage_stig_2022_legal_notice_text` |
| Evidence and explicit manual review | `windows_manage_stig_2022_manual_evidence` and `windows_manage_stig_2022_manual_review_rules` |

Explicit manual-review IDs require nonempty evidence and retain MANUAL rather
than automatically passing or changing settings. Use this for organizational,
application-account, Exchange/Credential Guard or external password-filter
exceptions requiring independent review. A disabled password-complexity input
is accepted only when its canonical rule is explicitly retained for manual
review with evidence. DC-specific automation remains outside scope; DC source
rules are NOT_APPLICABLE on member/standalone systems and MANUAL on DCs.

```yaml
- name: Assess Windows Server 2022 without security changes
  ansible.builtin.include_role:
    name: infra.windows_ops.windows_manage_stig
  vars:
    windows_manage_stig_2022_audit_only: true
```

Run both controller targets with `ansible-test integration
windows_ops_test_stig_2019_catalog windows_ops_test_stig_2022_catalog --docker
default`. The Windows target dispatches by actual OS. Use an absolute inventory
path and `--tags stig_2022_focused` for focused 2022 apply/read-back/idempotence
and restoration checks, or `--tags stig_report_fixture` for unresolved-report
fixtures. Without tags, the 2022 branch runs the full source audit/report/safety
and focused mutation scenarios. These tests do not replace qualification of
other applicable rule variants, domain/Core, exceptions or disruptive behavior.

### Windows Server 2019 V3R9

The 2019 implementation uses the complete, versioned DISA V3R9 source catalog.
Each selected V-ID produces one finding carrying the exact source title,
severity, rule revision, CCI references, check/fix references and source hash.
Source inventory, applicability, assessed findings and compliance are separate
counts; a catalog entry is not evidence that its control passed.

V3R9 is a **sunset DISA publication**. This role retains that baseline for
Windows Server 2019; it does not claim ongoing DISA updates or formal scanner
certification. Downloaded manual XCCDF rule definitions are not an executable
SCC/SCAP benchmark.

For Windows Server 2019:

* `windows_manage_stig_2019_audit_only: true` reads security state without
  remediation. Actual Ansible `--check` also preserves security state. Reports
  and temporary assessment exports may still be created and cleaned.
* `windows_manage_stig_only_rules`, `windows_manage_stig_skip_rules` and
  `windows_manage_stig_categories` apply before rule execution. Skip takes
  precedence; excluded rules produce no finding. Empty `only_rules` retains the
  role's intentional run-all default. A selective-remediation caller must reject
  an empty selection before invoking that default.
* Select canonical V3R9 vulnerability IDs such as `V-205660`. Removed IDs such as
  `V-205728`, fabricated suffixes and unknown IDs fail validation. They are not
  silently translated to a different requirement. Use `user_rights` for the
  user-rights category.
* Automated paths read actual state after remediation. Check-mode predictions
  are never promoted to PASS. Audit success/failure controls preserve the paired
  flag; source-permitted ranges, absent values and principal-set alternatives
  are assessed explicitly.
  A finding's `changed` value requires both a module change indication and an
  independently observed before/after state difference.
* Account-policy and user-right findings record `policy_scope`. Standalone
  servers use the local security-policy export; domain-joined servers require
  merged domain/local evidence. A missing export section remains an error.
* Registry configuration does not by itself establish running VBS/Credential
  Guard. Those checks also query effective runtime state. Server Core,
  domain/member and feature-removal applicability are evaluated explicitly.
* `MANUAL`, `ERROR` and `NOT_APPLICABLE` are distinct from PASS. Manual findings
  retain the complete authoritative check/fix instructions, including servicing
  support review, application/organizational evidence and all-user policy/ACL
  verification. DC-specific automation is outside this implementation's
  productization scope: DC controls are not applicable on member/standalone
  hosts and retain manual instructions on DCs.
  `windows_manage_stig_2019_manual_evidence` accepts a mapping from canonical
  V-ID to operator evidence notes/references. The finding retains that evidence
  for review; supplying it never automatically changes MANUAL to PASS.
* `windows_manage_stig_2019_allow_disruptive` defaults to `false`. Rules that
  may interrupt AAP/WinRM, authentication or hardware-backed protection remain
  manual in apply mode until explicitly approved. Audit and check-mode reads
  remain available. Before opting in, review the reported impact and arrange an
  independent recovery path; the role does not reboot automatically.
* Set `windows_manage_stig_2019_security_log_size_kb` to the capacity measured to
  hold at least one week of the system's audit records, and supply the supporting
  measurement in `windows_manage_stig_2019_security_log_sizing_evidence`.
  The default `0` requests
  manual review and makes no retention-capacity change. DISA's 5120000 KB example
  is not an unconditional minimum. Registry readback validates the supplied
  capacity; the operator must retain the audit-volume evidence supporting it.
* `windows_manage_stig_2019_direct_audit_forwarding: true` requires nonempty
  `windows_manage_stig_2019_forwarding_evidence`. It records the documented
  direct-audit-server applicability exception for event-log capacity rules.
* `windows_manage_stig_2019_ftp_required: true` requires
  `windows_manage_stig_2019_ftp_approval` documenting the ISSO-approved FTP role;
  the role then preserves the FTP service. The normal path targets the source's
  `Web-Ftp-Service` feature.
* `windows_manage_stig_2019_sharepoint_host: true` requires
  `windows_manage_stig_2019_sharepoint_evidence` and records the source FIPS
  applicability exception. These evidence inputs are explicit operator
  attestations, not automatic detection of organizational approval.
* The complete USG banner is the default for
  `windows_manage_stig_2019_legal_notice_text`. The legacy
  `windows_manage_stig_legal_notice_text` override remains recognized. Abbreviated
  text cannot pass the source comparison. The caption default is
  `DoD Notice and Consent Banner`; source-equivalent organization-defined
  captions require manual review.

JSON reports include canonical findings, benchmark provenance and observed
outcome counts. The compliance score uses applicable selected rules, includes
unresolved manual/error outcomes in that denominator and never counts them as
passes. No fixed implementation-coverage percentage is advertised.

Run the controller source/selection/comparison suite with
`ansible-test integration windows_ops_test_stig_2019_catalog --docker default`.
Run the existing Windows target with
`ansible-test windows-integration windows_ops_test_windows_manage_stig --docker default --inventory /absolute/path/to/tests/integration/inventory.winrm`
against a disposable host. Its 2019 branch performs a full audit-only/check-mode
assessment and focused registry, account-policy and paired-audit remediation,
with independent state reads, emitted JSON/HTML report assertions and verified
restoration. Use an absolute inventory path across supported controller versions.
It does not run blanket
hardening before the focused fixtures. Passing these cases does not replace
separate domain/Core, disruptive-control, all-rule and product-level qualification.
Use `--tags stig_2019_focused` to rerun the focused fixtures with independent
security snapshots, or `--tags stig_report_fixture` for synthetic unresolved
report outcomes. Both fixtures verify their cleanup.

Run the read-only feature-handler regression fixtures with the Windows
integration target and `--tags stig_feature_info`. These cover installed, absent
and unknown feature queries, check mode and installation-state nonmutation
on the available Windows Server fixture; they do not qualify its whole benchmark.

### STIG Control Metadata

* **windows_manage_stig_classification**: Security classification level. Default: **Unclassified**
* **windows_manage_stig_organization**: Organization name for audit trails. Default: **Organization Name**

### Platform capabilities and legacy hardening

The canonical 2019/2022/2025 paths execute source-mapped controls. They do not infer
STIG conformance from optional platform capability flags or run unrelated
version-feature hardening. Existing 2019 public options remain supported.


The focused Windows target includes indefinite-lockout check-mode, native
read-back, idempotence and restoration cases. Run only that fixture with
`--tags stig_2022_lockout` when using the documented Windows integration command.

Rule selection
--------------

For Windows Server 2019, 2022 and 2025, select canonical V-IDs with
`windows_manage_stig_only_rules`, exclude them with
`windows_manage_stig_skip_rules`, and restrict categories with
`windows_manage_stig_categories`. Skip takes precedence. An empty `only_rules`
list retains the role's run-all default; callers implementing selected
remediation must reject an unintended empty selection before invoking the role.

Supported categories are `account_policies`, `audit_policies`, `user_rights`,
`security_options`, `registry_settings`, `system_services` and `manual_controls`.
Use these variables for canonical selection. Rule-ID, severity and execution
mode tags are not implemented selectors for these workflows. AAP `job_tags`
integration must translate and validate the requested selection at the caller
boundary and qualify the complete assess/remediate/verify workflow.

Select only password history on Windows Server 2022:

```bash
ansible-playbook playbook.yml -e '{"windows_manage_stig_only_rules":["V-254288"]}'
```

Select only account-policy controls:

```bash
ansible-playbook playbook.yml -e '{"windows_manage_stig_categories":["account_policies"]}'
```

Dependencies
------------

The role uses `ansible.windows` and `community.windows`; install the collection
dependencies declared in `galaxy.yml`. No other role is an implicit dependency.

Example Playbook
----------------

### Basic STIG Hardening

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply DISA STIG hardening
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_generate_report: true
        windows_manage_stig_report_format: "html"
        windows_manage_stig_organization: "My Organization"
```

### STIG Compliance Validation (Check Mode)

```yaml
- hosts: windows_servers
  check_mode: true
  tasks:
    - name: Validate STIG compliance
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_generate_report: true
        windows_manage_stig_report_format: "json"
        windows_manage_stig_fail_on_non_compliance: true
        windows_manage_stig_compliance_threshold: 95
```

### Category Selection

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply selected registry controls
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_categories: [registry_settings]
```

### Selective Control Application

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply specific STIG controls
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_only_rules:
          - "V-254288"  # Password history
          - "V-254289"  # Maximum password age
          - "V-254290"  # Minimum password age
```


License
-------

GNU General Public License v3.0 or later

See [LICENCE](https://github.com/redhat-cop/infra.windows_ops/blob/main/LICENSE) to see the full text.

Author Information
------------------

- Ansible Ecosystem Engineering team (@eco-ansible-content)
