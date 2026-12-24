# Windows Server 2022 machine registry remediation

The v5.1.0 catalog enables 260 additional single-value DWORD/string recommendations
through the existing registry transaction. Each path, name, type and required
value and permitted bounds/alternatives match the independently pinned source mapping. Service startup controls
remain with their existing assessments until service-aware remediation is added.

Native mutation coverage validates representative equal, range and alternative
controls plus the installed Event Log policy definitions; the remaining source
mappings are validated against the independent source index and controller
contracts. This change also expands the existing
`windows_manage_cis_allow_disruptive` approval to these 2022 registry controls.

Two safety limits go beyond the publisher's source range. Rule `18.10.91.1`
remains assessment-only during WinRM execution because disabling remote shell
access would terminate the management path. Windows LAPS password length is
bounded to 64 characters, and password age is 1–30 days for Active Directory
or 7–30 days for Microsoft Entra ID. An absent or unsupported LAPS backup
destination cannot receive a compliant age result.

Select exact rule IDs with `windows_manage_cis_only_rules`. Review each selected
recommendation's impact and source procedure before applying it. The new controls
require `windows_manage_cis_allow_disruptive: true` as well as
`windows_manage_cis_audit_only: false`. Without approval, the role reads and reports
the actual value. Audit and caller check mode perform no policy writes. A repeat
application leaves a compliant value unchanged. Values inside a permitted range or
source alternative set are preserved, including stronger settings. Strings retain
their source registry type. Reports show the full accepted bounds or alternatives,
separately from the selected remediation target.

For example, after reviewing the intended Windows Server 2022 inventory:

```yaml
windows_manage_cis_profile: Level 2
windows_manage_cis_only_rules: ['2.3.7.1']
windows_manage_cis_audit_only: false
windows_manage_cis_allow_disruptive: true
```

The transaction independently reads before and after configuration, reports the
actual type/value and records only observed changes. It never deletes the entire
policy key. Only selected, noncompliant named values are reconciled. Keep all
original source/profile selection restrictions.

This implements configured machine registry values. Domain GPO creation and
persistence automation, policy-refresh/reboot effects and domain qualification
remain open work. Standalone observations remain unscored. An installed handler
or a successful registry write does not establish full recommendation compliance.

The Windows/domain policy owner must use the rule's retained source procedure
to review winning policy and its operational requirements. Record the target,
benchmark, selected ID, approval, before/after state and independent audit after
required policy refresh or restart. Retain unresolved domain/persistence work as
pending automation/qualification; missing fixtures do not make it inherently
manual. Actual human decisions retain their separate rule-specific procedures.
