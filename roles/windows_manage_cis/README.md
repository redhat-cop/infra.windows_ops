windows_manage_cis
==================

A role for Windows Server CIS assessment, selected remediation and reporting. Supports Windows Server 2019, 2022, and 2025; the source-pinned Server 2025 Member Server coverage and manual boundaries are described below.

Requirements
------------

* Windows Server 2019, 2022, or 2025
* PowerShell 5.1 or higher
* Administrative privileges on target systems
* Collection dependencies (see `galaxy.yml` and `meta/runtime.yml` for version requirements)

**Supported CIS Benchmarks:**
* Windows Server 2019: v3.0.0 (Level 1: 165 controls, Level 2: 45 controls)
* Windows Server 2022: v3.0.0 (Level 1: 165 controls, Level 2: 45 controls)
* Windows Server 2025: source-pinned v2.1.1 (312 L1 / 390 cumulative L2 Member Server recommendations; 287 / 361 configuration handlers). See the Server 2025 coverage section below for manual procedures and qualification limits.

Role Variables
--------------

### Execution Controls

* **windows_manage_cis_generate_report**: Enable/disable compliance report generation. Default: **true**
* **windows_manage_cis_report_format**: Legacy report format, default **json**. Server 2025 always writes matching JSON and HTML source-identified reports.
* **windows_manage_cis_report_path**: Directory path for report output. Default: **/tmp/cis_compliance_report**
* **windows_manage_cis_fail_on_non_compliance**: Fail playbook if compliance threshold not met. Default: **false**

### Benchmark Configuration

* **windows_manage_cis_benchmark_version**: Runtime benchmark identity; Server 2025 is pinned to **v2.1.1**.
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

Server 2025 uses the account-policy overrides above. Its other machine policy targets
come from the pinned source descriptors; legacy firewall and feature variables do not
override those descriptors.

### Category Controls

* **windows_manage_cis_categories**: List of CIS control categories to execute. Default includes:
  - password_policies (CIS 1.1.x)
  - account_lockout (CIS 1.2.x)
  - user_rights_assignment (CIS 2.2.x)
  - security_options (CIS 2.3.x)
  - system_services (CIS 5.x)
  - advanced_audit_policies (CIS 17.x)
  - event_log (CIS 18.10.26.x)
  - administrative_templates (CIS 18.x)
  - windows_firewall (CIS 9.x)
  - additional_registry (CIS 19.x)

### Version-Specific Features (Windows Server 2025)

Server 2025 build 26100 uses only the source-pinned v2.1.1 catalog. Legacy Azure Arc,
zero-trust and AD 32k feature tasks are bypassed and are not CIS evidence. Review the
[per-control coverage document](../../docs/compliance/cis-windows-server-2025.md)
and use the [Server 2025 assessment example](../../docs/examples/windows_2025_cis_level2.yml).

**Legacy Windows Server 2022 features:**
* **DNS-over-HTTPS** (CIS 18.10.DNS.1): Encrypted DNS queries
* **TLS 1.3**: Default encryption protocol (automatically verified)

**Server 2025:** The legacy feature list above does not apply to its source-pinned execution. Deployment prerequisites and manual review remain explicit.

Tags
----

For Server 2025, select exact source IDs with `windows_manage_cis_only_rules` /
`windows_manage_cis_skip_rules` and categories with `windows_manage_cis_categories`.
The tag examples below describe the legacy implementations; they are not a verified
Server 2025 source-rule selection interface.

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


Server 2025 source-pinned coverage
---------------------------------

Server 2025 build 26100 uses **CIS v2.1.1**, with all **428** source
recommendations accounted for in the [per-control coverage and manual procedures](../../docs/compliance/cis-windows-server-2025.md).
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
