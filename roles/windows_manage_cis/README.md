windows_manage_cis
==================

A role for CIS Windows Server assessment, selected remediation and reporting. Windows Server 2022 uses the source-pinned implementation described below; automation is partial.

Requirements
------------

* Windows Server 2019, 2022, or 2025
* PowerShell 5.1 or higher
* Administrative privileges on target systems
* Collection dependencies (see `galaxy.yml` and `meta/runtime.yml` for version requirements)

**Supported CIS Benchmarks:**
* Windows Server 2019: v3.0.0 (Level 1: 165 controls, Level 2: 45 controls)
* Windows Server 2022: **v5.1.0**, 299 L1 Member Server recommendations and 371 L2 including L1. **37 remediation handlers**, **314 additional read-only L2 assessments** and **20 documented manual controls**; all 408 source recommendations have audit/remediation runbooks. See the [2022 coverage matrix](docs/windows-server-2022/README.md) for exact assessment and qualification scope.
* Windows Server 2025: v1.0.0 (Level 1: 165 controls, Level 2: 45 controls)

Windows Server 2022 execution
-----------------------------

Use exact source IDs with `windows_manage_cis_only_rules` and
`windows_manage_cis_skip_rules`. Level 2 includes Level 1. Unknown, partial,
DC-only and Next Generation IDs are rejected for the selected Member Server profile.
The executor requires native build 20348 and a server/member domain role;
standalone fixtures produce unscored `AUDITED` evidence.

Set `windows_manage_cis_audit_only: true` to assess without policy changes.
Actual caller check mode also prevents policy writes. Lockout changes require
`windows_manage_cis_allow_disruptive: true`; all other implemented controls can
remediate in apply mode. Independent before/after reads establish changes.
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
controls have an assessment or a specific manual boundary; full remediation and
benchmark qualification remain partial.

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
Native qualification remains limited to the environments actually tested in CI.

Role Variables
--------------

### Execution Controls

* **windows_manage_cis_generate_report**: Enable/disable compliance report generation. Default: **true**
* **windows_manage_cis_report_format**: Report output format. Valid values: **json**, **html**, **yaml**. Default: **json**
* **windows_manage_cis_report_path**: Directory path for report output. Default: **/tmp/cis_compliance_report**
* **windows_manage_cis_fail_on_non_compliance**: Fail playbook if compliance threshold not met. Default: **false**

### Benchmark Configuration

* **windows_manage_cis_benchmark_version**: CIS Benchmark version. Default: **v1.0.0**
* **windows_manage_cis_profile**: CIS compliance profile. Valid values: **Level 1**, **Level 2**. Default: **Level 1**
* **windows_manage_cis_skip_rules**: List of CIS rule IDs to skip. Default: **[]**
* **windows_manage_cis_only_rules**: List of specific CIS rule IDs to run (empty = run all). Default: **[]**

### Policy Controls (Level 1 Defaults)

* **windows_manage_cis_password_history_size**: Enforce password history. Default: **24**
* **windows_manage_cis_maximum_password_age**: Maximum password age in days. Default: **365**
* **windows_manage_cis_minimum_password_age**: Minimum password age in days. Default: **1**
* **windows_manage_cis_minimum_password_length**: Minimum password length. Default: **14**
* **windows_manage_cis_password_complexity**: Require complex passwords. Default: **true**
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
  - audit_policies (CIS 17.x)
  - advanced_audit_policies (CIS 18.x)
  - administrative_templates (CIS 18.x)
  - windows_firewall (CIS 9.x)
  - registry_settings (CIS Various)

### Legacy version-specific features (outside the 2022 source-pinned path)

The role automatically detects the Windows Server version and applies appropriate controls. Windows Server 2025 introduces additional Level 2 controls:

* **Azure Arc Integration** (CIS 18.10.89.1): Centralized security baseline management
* **Zero Trust Network Access** (CIS 19.7.1): Zero Trust network policies
* **AD 32k Page Support** (CIS 18.10.90.1): Enhanced Active Directory performance and security

**Legacy feature declarations (not executed for the source-pinned 2022 benchmark):**
* **DNS-over-HTTPS** (CIS 18.10.DNS.1): Encrypted DNS queries
* **TLS 1.3**: Default encryption protocol (automatically verified)

**Note:** Version-specific features are automatically detected and applied. No manual configuration required.

Legacy tags (other OS execution)
-------------------------------

This role supports granular execution control through Ansible tags:

### Category Tags

* **password_policies**: Password policy controls (CIS 1.1.x)
* **account_lockout**: Account lockout policy (CIS 1.2.x)
* **user_rights_assignment**: User rights assignment (CIS 2.2.x)
* **security_options**: Security option settings (CIS 2.3.x)
* **system_services**: Windows service configuration (CIS 5.x)
* **audit_policies**: Audit policy configuration (CIS 17.x)
* **advanced_audit_policies**: Advanced audit policies (CIS 18.x)
* **administrative_templates**: Administrative template settings (CIS 18.x)
* **windows_firewall**: Windows Firewall configuration (CIS 9.x)
* **registry_settings**: Registry-based controls

### Execution Control Tags

* **setup**: Variable and configuration initialization
* **audit**: Audit-only tasks (no changes)
* **hardened**: Apply hardening changes
* **scored**: Scored CIS controls only
* **compliance**: Compliance validation tasks

### CIS Rule ID Tags

Individual controls can be targeted using tags like **cis_1.1.1**, **cis_2.2.5**, etc.

### Example Tag Usage

Run only password policies:
```bash
ansible-playbook playbook.yml --tags password_policies
```

Skip Windows Firewall configuration:
```bash
ansible-playbook playbook.yml --skip-tags windows_firewall
```

Run specific CIS control:
```bash
ansible-playbook playbook.yml --tags cis_1.1.1
```

Dependencies
------------

- NA

Example Playbook
----------------

### Basic CIS Level 1 Hardening

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply CIS Level 1 hardening
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_cis
      vars:
        windows_manage_cis_profile: "Level 1"
        windows_manage_cis_generate_report: true
        windows_manage_cis_report_format: "html"
```

### Drift Detection (Check Mode)

```yaml
- hosts: windows_servers
  tasks:
    - name: Detect CIS compliance drift
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_cis
      vars:
        windows_manage_cis_generate_report: true
        windows_manage_cis_report_format: "json"
      check_mode: true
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
