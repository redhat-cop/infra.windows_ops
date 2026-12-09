windows_manage_cis
==================

A role for Windows Server CIS assessment, selected policy remediation and reporting. Benchmark automation is partial; the source and implementation scope below identifies supported controls and remaining work.

Requirements
------------

* Windows Server 2019, 2022, or 2025
* PowerShell 5.1 or higher
* Administrative privileges on target systems
* Collection dependencies (see `galaxy.yml` and `meta/runtime.yml` for version requirements)

**Source and implementation scope:**
* Windows Server 2019: source-pinned CIS **v5.0.1**, with **297 Level 1 - Member Server** recommendations and **366 Level 2 - Member Server** recommendations including L1. Nine account-policy controls and all 27 Member Server advanced-audit controls have configuration handlers. Other recommendations remain explicit `MANUAL` findings with `automation_pending` or source-manual status; this is a partial implementation, not complete benchmark automation.
* Windows Server 2022: source-pinned CIS **v5.1.0**, with **299 Level 1 - Member Server** recommendations and **371 Level 2 - Member Server** recommendations including L1. Nine account-policy, 27 advanced-audit and one registry recommendation have configuration handlers. The remaining **262 L1 / 334 L2** recommendations retain explicit manual/unimplemented findings.
* Windows Server 2025: source-pinned CIS **v2.1.1**, with **312 Level 1 - Member Server** recommendations and **390 Level 2 - Member Server** recommendations including L1. Nine account-policy, 27 advanced-audit and one registry recommendation have configuration handlers. The remaining **275 L1 / 353 L2** recommendations retain explicit manual/unimplemented findings.

The 2019, 2022 and 2025 source indexes were checked against all 400, 408 and 428 recommendation
headings and their complete tables of contents. DC-only and optional Next Generation profiles are
excluded from Member Server selection. Full source PDFs are acquired separately;
the role records the pinned source hash and physical PDF page references.

### Source-pinned Windows Server execution

Use `windows_manage_cis_profile: Level 1` or `Level 2`; unknown, out-of-profile and
partial rule IDs are rejected. Categories and skips filter the exact selected set.
Level 2 inherits L1 rather than selecting only the additional L2 recommendations.
The current `1.2.3` is manual administrator account lockout; reset-counter
configuration is `1.2.4`.

Recommendation identities differ between the supplied sources:

| Recommendation | 2019 v5.0.1 | 2022 v5.1.0 / 2025 v2.1.1 |
| --- | --- | --- |
| Relax minimum password length limits | Outside this source | `1.1.6` |
| Store passwords using reversible encryption | `1.1.6` | `1.1.7` |

The 2022/2025 `1.1.6` handler requires `RelaxMinimumPasswordLengthLimits` to be DWORD 1
under `HKLM:\SYSTEM\CurrentControlSet\Control\SAM`. Type and value are independently
read before and after execution. Overrides raising the local minimum password
length above 14 require that effective setting before account-policy writes;
select `1.1.6` or configure the dependency explicitly. Unselected settings are preserved.

Set `windows_manage_cis_audit_only: true` for assessment. Actual Ansible check mode
also prevents security policy writes. Reports may still be written when enabled;
set `windows_manage_cis_report_in_check_mode: false` to suppress them in audit or
check mode. Supported controls read effective policy before/after execution and
preserve values satisfying the source bounds, including stricter valid values.
Requested overrides must remain within the source limits. Unselected policies
are not rewritten. Lockout changes additionally require
`windows_manage_cis_allow_disruptive: true`; dependency conflicts fail before
policy writes. There is no automatic reboot.

The advanced-audit implementation follows the exact source IDs and GUID metadata.
Recommendations saying 'include' preserve the other enabled flag; exact-state
recommendations enforce the source flag set. In all three pinned sources, `17.8.1` requires exactly
Success. The audit-policy dependency currently requires English subcategory names
and output; missing or unrecognized evidence fails closed. Changes affect effective
system audit policy; local/domain GPO persistence is not verified.

Domain-joined member results describe effective host policy. They do not verify
Default Domain Policy placement or domain-user Password Settings Objects.
Standalone hosts expose configuration evidence as unscored `AUDITED`.
Native CIM build, product type and domain role must match the selected source.
The source-pinned entry points reject domain controllers and clients. Full Member/Core/transport qualification
remains pending.

2019/2022/2025 JSON and HTML reports retain source/profile identity, all selected outcomes
and partial coverage. An unresolved or unimplemented recommendation never becomes
PASS, and selecting no recommendations never produces a 100% score.

Run controller regressions with:

```console
ansible-test integration windows_ops_test_cis_2019_catalog --docker default --python 3.13 --requirements
ansible-test integration windows_ops_test_cis_2022_catalog --docker default --python 3.13 --requirements
ansible-test integration windows_ops_test_cis_2025_catalog --docker default --python 3.13 --requirements
```

The Windows target `windows_ops_test_windows_manage_cis` dispatches 2019/2022/2025 fixtures
from native build facts. Its selected history-policy and exact/inclusive audit tests cover audit, actual
check mode, apply, repeat no-op, skip precedence, unrelated-policy preservation
and independently verified restoration. Audit fixtures query all 27 source GUIDs separately via auditpol, verify native names, and prove unselected subcategories remain unchanged. These tests require an approved
disposable fixture matching the selected native OS build; their existence is not evidence of a passing
native run. The `cis_2022_registry` and `cis_2025_registry` fixtures separately verify relaxation-policy
audit/check/apply/repeat/skip behavior and restore the exact original named value.
Report fixtures verify report suppression and enabled reporting in caller check mode.

Role Variables
--------------

### Execution Controls

* **windows_manage_cis_audit_only**: Assess without security policy writes. Default: **false** (the role retains its explicit hardening mode).
* **windows_manage_cis_allow_disruptive**: Approve selected lockout changes. Default: **false**.

* **windows_manage_cis_generate_report**: Enable/disable compliance report generation. Default: **true**
* **windows_manage_cis_report_format**: Retained for compatibility; source-pinned implementations always write matching JSON and HTML files.
* **windows_manage_cis_report_path**: Directory path for report output. Default: **/tmp/cis_compliance_report**
* **windows_manage_cis_report_output_dir**: Target Windows report directory; defaults to `windows_manage_cis_report_path`. Set an appropriate Windows path for the target.
* **windows_manage_cis_report_in_check_mode**: Write reports during audit/check mode. Default: **true**.
* **windows_manage_cis_fail_on_non_compliance**: Fail playbook if compliance threshold not met. Default: **false**

### Benchmark Configuration

* **windows_manage_cis_benchmark_version**: Detected source version: **v5.0.1** for 2019, **v5.1.0** for 2022 and **v2.1.1** for 2025.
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

Legacy Azure Arc, zero-trust, AD 32k-page, DNS-over-HTTPS and TLS feature flags
are retained for compatibility. Source-pinned execution bypasses their older
feature tasks. They do not establish CIS recommendation coverage.

Selection and execution modes
-----------------------------

For 2019/2022/2025, use exact source IDs in `windows_manage_cis_only_rules` and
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

See [LICENCE](https://github.com/redhat-cop/infra.windows_ops/blob/main/LICENSE) to see the full text.

Author Information
------------------

- Ansible Ecosystem Engineering team (@eco-ansible-content)
