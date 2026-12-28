windows_manage_cis
==================

A role for CIS Windows Server assessment, selected remediation and reporting.
It uses source-pinned 2019/2022/2025 implementations. Member Server assessment,
reporting, and selective remediation workflows are qualified; full
all-rule remediation, Server Core, domain-controller execution, and additional
transports remain outside the current scope.

Requirements
------------

* Windows Server 2019, 2022, or 2025
* PowerShell 5.1 or higher
* Administrative privileges on target systems
* Collection dependencies (see `galaxy.yml` and `meta/runtime.yml` for version requirements)

**Source and implementation scope:**
* Windows Server 2019: source-pinned CIS **v5.0.1**, with **297 Level 1 - Member Server** recommendations and **366 Level 2 - Member Server** recommendations including L1. Nine account-policy controls, all 27 Member Server advanced-audit controls and 255 registry recommendations have configuration handlers. L1 selects 227 automated configuration recommendations and 70 operator workflows; L2 selects 291 and 75 respectively. The [2019 coverage register](docs/windows-server-2019/coverage.md) accounts for all 400 source recommendations, including the separate DC/Next Generation dispositions. Every operator workflow has a reason, policy location, procedure and evidence requirements. Documentation coverage does not establish host compliance or full native qualification.
* Windows Server 2022: **v5.1.0**, 299 L1 Member Server recommendations and 371 L2 including L1. **310 configured-value remediation handlers**, **41 additional read-only L2 assessments** and **20 documented owner/manual findings**; all 408 source recommendations have audit/remediation runbooks. See the [2022 coverage matrix](docs/windows-server-2022/README.md) for exact assessment and qualification scope.
* Windows Server 2025: source-pinned CIS **v2.1.1**, with complete recommendation accounting and manual procedures in the [2025 coverage register](CIS_2025_COVERAGE.md).

The 2019 source index was checked against all 400 recommendation headings and the
complete table of contents. DC-only and optional Next Generation profiles are
excluded from Member Server selection. Full source PDFs are acquired separately;
the role records the pinned source hash and physical PDF page references.

### Windows Server 2019 execution

Use `windows_manage_cis_profile: Level 1` or `Level 2`; unknown, out-of-profile and
partial rule IDs are rejected. Categories and skips filter the exact selected set.
Level 2 inherits L1 rather than selecting only the additional L2 recommendations.
The current `1.2.3` is manual administrator account lockout; reset-counter
configuration is `1.2.4`.

Set `windows_manage_cis_audit_only: true` for assessment. Actual Ansible check mode
also prevents security policy writes. Reports may still be written when enabled;
set `windows_manage_cis_report_in_check_mode: false` to suppress them in audit or
check mode. Supported controls read effective policy before/after execution and
preserve values satisfying the source bounds, including stricter valid values.
Requested overrides must remain within the source limits. Unselected policies
are not rewritten. Lockout changes additionally require
`windows_manage_cis_allow_disruptive: true`; all registry changes require the same approval. Dependency conflicts fail before
policy writes. There is no automatic reboot.

The advanced-audit implementation follows the exact source IDs and GUID metadata.
Recommendations saying 'include' preserve the other enabled flag; exact-state
recommendations enforce the source flag set. In v5.0.1, `17.8.1` requires exactly
Success. The audit-policy dependency currently requires English subcategory names
and output; missing or unrecognized evidence fails closed. Changes affect effective
system audit policy; local/domain GPO persistence is not verified.

2019 registry source bounds are pinned to the catalog. Existing public inputs below are honored for the selected recommendation, including stricter targets. Values outside the publisher bounds and malformed values fail before any policy write. Only selected recommendations validate their mapped registry inputs. A request for a 65,536 KB application log therefore requires at least 65,536 KB, while preserving an already larger compliant value.

| Source ID | Supported existing registry input |
| --- | --- |
| 18.6.19.2.1 | `windows_manage_cis_ipv6_disabled_components` |
| 18.5.1 | `windows_manage_cis_mss_autoadminlogon` |
| 18.5.3 | `windows_manage_cis_mss_disableipsourcerouting` |
| 18.5.4 | `windows_manage_cis_mss_enableicmpredirect` |
| 18.5.5 | `windows_manage_cis_mss_keepalivetime` |
| 18.5.7 | `windows_manage_cis_mss_performrouterdiscovery` |
| 18.5.8 | `windows_manage_cis_mss_safedllsearchmode` |
| 18.5.10 | `windows_manage_cis_mss_tcpmaxdataretransmissions` |
| 18.5.11 | `windows_manage_cis_mss_warningleveltcp` |
| 18.10.26.1.2 | `windows_manage_cis_application_log_maximum_size` |
| 18.10.26.2.2 | `windows_manage_cis_security_log_maximum_size` |
| 18.10.26.4.2 | `windows_manage_cis_system_log_maximum_size` |
| 18.10.26.1.1 | `windows_manage_cis_application_log_retention_method` |
| 18.10.26.2.1 | `windows_manage_cis_security_log_retention_method` |
| 18.10.26.4.1 | `windows_manage_cis_system_log_retention_method` |
| 18.10.81.2 | `windows_manage_cis_allow_windows_ink_workspace` |
| 18.6.8.1 | `windows_manage_cis_insecure_logons_to_smb_servers` |
| 9.1.3 | `windows_manage_cis_windows_firewall_domain_settings_display_notification` |

Legacy inputs whose recommendations moved to operator workflows are deprecated for 2019; use the per-control procedure and verify the result independently. Legacy feature inputs absent from v5.0.1, including `windows_manage_cis_winrm_allow_auto_config`, do not override this benchmark. To retain an approved non-CIS exception, put the exact v5.0.1 ID in `windows_manage_cis_skip_rules` and configure that exception in a separate task or governing GPO. Existing non-2019 input behavior is retained. Numeric ID and task-tag mappings from the older source must migrate to the exact selectors documented above.

Registry results describe configured machine policy in the native 64-bit view and require independent workload and governing-GPO verification after refresh. Compliant source ranges and alternatives are preserved. Hardware, directory-backend, native-service and per-user requirements retain operator workflows.

Domain-joined account/audit results describe effective host policy. They do not verify
Default Domain Policy placement or domain-user Password Settings Objects.
Standalone hosts expose configuration evidence as unscored `AUDITED`, rather
than claiming Member Server compliance. Domain-controller and client execution
are rejected by the 2019 entry point. The current release scope is Member Server
assessment; Server Core, additional transports, and domain-controller execution
are outside this workflow.

2019 JSON and HTML reports retain source/profile identity, all selected outcomes
and configuration/operator-workflow coverage. Every selected recommendation must
appear exactly once; a missing or duplicate selected recommendation fails before
report generation. An unresolved recommendation never becomes PASS, and selecting
no recommendations never produces a 100% score.

Run controller regressions with:

```console
ansible-test integration windows_ops_test_cis_2019_catalog --docker default --python 3.13 --requirements
```

The Windows target `windows_ops_test_windows_manage_cis` dispatches 2019 fixtures
from native build facts. Its selected history-policy and exact/inclusive audit tests cover audit, actual
check mode, apply, repeat no-op, skip precedence, unrelated-policy preservation
and independently verified restoration. Audit fixtures query all 27 source GUIDs separately via auditpol, verify native names, and prove unselected subcategories remain unchanged. These tests require an approved
disposable Server 2019 fixture; their existence is not evidence of a passing
native run. The 2022 fixtures are described below; legacy 2025 fixtures use actual check mode.

Windows Server 2022 execution
-----------------------------

Use exact source IDs with `windows_manage_cis_only_rules` and
`windows_manage_cis_skip_rules`. Level 2 includes Level 1. Unknown, partial,
DC-only and Next Generation IDs are rejected for the selected Member Server profile.
The executor requires native build 20348 and a server/member domain role;
standalone fixtures produce unscored `AUDITED` evidence.

Set `windows_manage_cis_audit_only: true` to assess without policy changes.
Actual caller check mode also prevents policy writes. Lockout changes require
`windows_manage_cis_allow_disruptive: true`. The additional 260 single-value DWORD/string
registry remediations require the same approval; the existing password-length
relaxation setting retains its prior behavior. Windows LAPS backup-directory
remediation additionally requires an explicit compatible
`windows_manage_cis_laps_backup_directory` selection (`0` assessment only,
`1` Microsoft Entra ID, or `2` Windows Server Active Directory). Independent
before/after reads establish observed changes. See the
[registry execution scope](docs/windows-server-2022/registry_remediation.md)
for selection and remaining qualification.
GPO persistence and domain-account policy placement are not certified by these reads.
The source `1.1.6` is password-length relaxation; reversible encryption is `1.1.7`.
Minimum lengths above 14 require effective DWORD relaxation before an account write.

The 2022 implementation always writes JSON and HTML reports when enabled, using
`windows_manage_cis_report_output_dir` (defaults to `windows_manage_cis_report_path`).
Set a Windows directory, for example `C:\CISReports`. To suppress report writes
in audit/check mode, set `windows_manage_cis_report_in_check_mode: false`.
Unassessed/manual findings remain unresolved and in the compliance denominator.
When failure enforcement is enabled, every selected finding must be assessed
(`PASS` or `FAIL`) and the score must meet `windows_manage_cis_compliance_threshold`.
A lower threshold permits assessed failures; manual and unscored findings still fail
enforcement. The default threshold remains 100%.
Each finding retains its source page, documentation anchor and automation status.
The 2022 runbooks ship in the installed collection under
`roles/windows_manage_cis/docs/windows-server-2022/`; report documentation paths
are relative to the collection root on the controller.
The runbooks distinguish remediation handlers, read-only assessments and documented
manual boundaries. Read-only assessments perform no policy writes in any mode and
remain unscored `AUDITED` findings with separate configuration PASS/FAIL evidence.
Their remediation, policy persistence, restart/application requirements and domain
backend prerequisites require the approved policy owner. All selected Member Server
controls have an assessment or a specific manual boundary. Selective remediation
and reporting are qualified; complete all-rule remediation remains outside the
current release scope.

The legacy version-specific features and tag interface described later do not run
in the 2022 source-pinned path. For 2022 use rule-ID selectors, not CIS rule tags.
Other OS execution is preserved; this change introduces only 2022 CIS controls.

Controller validation:

```console
ansible-test integration windows_ops_test_cis_2022_catalog --docker default --requirements
```

The Windows target `windows_ops_test_windows_manage_cis` selects 2022 fixtures by
native build. They exercise audit, caller check mode, apply, repeat, skip, report
serialization, policy preservation and independently verified original-state restoration.
Native qualification is limited to the supported Member Server fixtures and
transports exercised by the retained test matrix.

Role Variables
--------------

### Execution Controls

* **windows_manage_cis_audit_only**: Assess source-pinned 2019/2022 controls without security policy writes. Default: **false** (the role retains its explicit hardening mode).
* **windows_manage_cis_allow_disruptive**: Approve lockout changes, 2019 registry changes and guarded 2022 registry remediation. Default: **false**.

* **windows_manage_cis_laps_backup_directory**: Explicit Windows LAPS backup destination for CIS 18.9.26.1. Use **0** for assessment only, **1** for Microsoft Entra ID, or **2** for Windows Server Active Directory. Default: **0**.

* **windows_manage_cis_generate_report**: Enable/disable compliance report generation. Default: **true**
* **windows_manage_cis_report_format**: Legacy 2025 format selector. The source-pinned 2019/2022 implementations always write matching JSON and HTML files.
* **windows_manage_cis_report_path**: Directory path for report output. Default: **/tmp/cis_compliance_report**
* **windows_manage_cis_report_output_dir**: Target Windows report directory; defaults to `windows_manage_cis_report_path`. Set an appropriate Windows path for the target.
* **windows_manage_cis_report_in_check_mode**: Write reports during audit/check mode. Default: **true**.
* **windows_manage_cis_fail_on_non_compliance**: Fail playbook if compliance threshold not met. Default: **false**

### Benchmark Configuration

* **windows_manage_cis_benchmark_version**: Detected source version; the 2019 implementation uses **v5.0.1** and 2022 uses **v5.1.0**.
* **windows_manage_cis_profile**: CIS compliance profile. Valid values: **Level 1**, **Level 2**. Default: **Level 1**
* **windows_manage_cis_skip_rules**: List of CIS rule IDs to skip. Default: **[]**
* **windows_manage_cis_only_rules**: List of specific CIS rule IDs to run (empty = run all). Default: **[]**

### Policy Controls (Level 1 Defaults)

* **windows_manage_cis_password_history_size**: Enforce password history. Default: **24**
* **windows_manage_cis_maximum_password_age**: Maximum password age in days. Default: **365**
* **windows_manage_cis_minimum_password_age**: Minimum password age in days. Default: **1**
* **windows_manage_cis_minimum_password_length**: Minimum password length. Default: **14**
* **windows_manage_cis_password_complexity_enabled**: Require complex passwords. Default: **true**
* **windows_manage_cis_account_lockout_threshold**: Failed login attempts before lockout. Default: **5**
* **windows_manage_cis_account_lockout_duration**: Account lockout duration in minutes. Default: **15**
* **windows_manage_cis_windows_firewall_domain_firewall_state**: Domain profile firewall state. Default: **On**

### Category Controls

* **windows_manage_cis_categories**: List of CIS control categories to execute. Default includes:
  - password_policies (CIS 1.1.x)
  - account_lockout (CIS 1.2.x)
  - user_rights_assignment (CIS 2.2.x)
  - security_options (CIS 2.3.x)
  - system_services (CIS 5.x)
  - advanced_audit_policies (CIS 17.x)
  - event_log (CIS 18.10.26.x in the 2019 source)
  - administrative_templates (CIS 18.x)
  - windows_firewall (CIS 9.x)
  - additional_registry (CIS 19.x)

### Legacy version-specific features

The legacy 2025 execution path includes collection-specific Azure Arc, zero-trust,
AD 32k-page, DNS-over-HTTPS and TLS feature logic. Their older labels have not
been reconciled with the received publisher benchmarks. They are outside the
2019/2022 catalogs and do not establish CIS L1/L2 recommendation coverage.

Selection and execution modes
-----------------------------

For 2019/2022, use exact source IDs in `windows_manage_cis_only_rules` and
`windows_manage_cis_skip_rules`, with categories in `windows_manage_cis_categories`.
Set `windows_manage_cis_audit_only: true` for assessment, or use actual Ansible
check mode. Skips take precedence. See the profile restrictions above.

```console
ansible-playbook playbook.yml -e '{"windows_manage_cis_only_rules":["1.1.1"],"windows_manage_cis_audit_only":true}'
```

Per-rule/job tag adapters still need implementation and qualification; existing
task tags are not a verified source-ID selection interface.

Dependencies
------------

Use the collection dependencies declared in `galaxy.yml`.

Example Playbook
----------------

### Apply implemented CIS Level 1 controls

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply implemented CIS Level 1 controls
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_cis
      vars:
        windows_manage_cis_profile: "Level 1"
        windows_manage_cis_generate_report: true
        windows_manage_cis_report_output_dir: 'C:\CISReports'
```

### Drift Detection (Check Mode)

```yaml
- hosts: windows_servers
  tasks:
    - name: Detect CIS compliance drift
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_cis
        apply:
          check_mode: true
      vars:
        windows_manage_cis_generate_report: true
        windows_manage_cis_report_output_dir: 'C:\CISReports'
```

### Selective Control Application

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply only password policies
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_cis
      vars:
        windows_manage_cis_only_rules:
          - "1.1.1"
          - "1.1.2"
          - "1.1.3"
          - "1.1.4"
```

License
-------

GNU General Public License v3.0 or later

See [LICENSE](https://github.com/redhat-cop/infra.windows_ops/blob/main/LICENSE) to see the full text.

Author Information
------------------

- Ansible Ecosystem Engineering team (@eco-ansible-content)


Server 2025 source-pinned coverage
---------------------------------

Server 2025 build 26100 uses **CIS v2.1.1**, with all **428** source
recommendations accounted for in the [per-control coverage and manual procedures](CIS_2025_COVERAGE.md).
Member Server selection contains **312 L1 / 390 cumulative L2** recommendations;
**287 L1 / 361 L2** have configuration handlers, and **25 L1 / 29 L2** require
the documented manual workflow. DC-only and optional NG controls are documented
outside the supported Member Server profile. Complete accounting does not establish
complete automation or certification.

Set `windows_manage_cis_audit_only: true` for assessment. New registry-policy,
user-right, security-option and service writes additionally require
`windows_manage_cis_allow_disruptive: true`; inherited check mode also prevents
security writes. Independent read-back drives the reported outcomes. Registry
results describe configured values; verify GPO persistence and activation separately.
Standalone evidence is unscored. Human review does not automatically become PASS.

Use exact IDs in `windows_manage_cis_only_rules` and `windows_manage_cis_skip_rules`;
skips win and Level 2 includes L1. Source `1.2.3` is manual administrator lockout;
reset lockout time is `1.2.4`. Reports preserve source identity and manual findings.
Set `windows_manage_cis_report_in_check_mode: false` to suppress report writes in
audit/check mode, and choose a Windows path with `windows_manage_cis_report_output_dir`.
The 2025 path bypasses legacy feature tasks. Other OS implementations retain their
existing behavior.

Run `ansible-test integration windows_ops_test_cis_2025_catalog --docker default --requirements`
for controller contracts. The native CIS target dispatches the 2025 fixtures by
native build and independently restores owned state. Passing these fixtures does
not qualify every recommendation, domain GPO, Server Core or transport combination.

Server 2025 workload exceptions use `windows_manage_cis_user_right_exceptions`,
a mapping of exact rule IDs to reviewed additional service-principal names/SIDs.
Detected workloads requiring review remain MANUAL and unchanged until their entry
is supplied (including an explicit empty list when no extras are required).
See [the coverage register](CIS_2025_COVERAGE.md#workload-dependent-user-rights).
