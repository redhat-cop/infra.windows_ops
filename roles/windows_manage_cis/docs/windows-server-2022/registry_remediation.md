# Windows Server 2022 machine registry remediation

The v5.1.0 catalog enables 260 additional single-value DWORD/string recommendations
through the existing registry transaction. Each path, name, type and required
value and permitted bounds/alternatives match the independently pinned source mapping. Service startup controls
remain with their existing assessments until service-aware remediation is added.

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

## Existing public inputs

The following existing inputs retain their Ansible variable precedence. Selected
inputs are checked against this OS's publisher limits before policy access;
unselected inputs do not affect another recommendation. Stricter numeric bounds
become the requested assessment target, while already stronger values and
permitted source alternatives are preserved. Boolean and retention choices use
the established registry representation. The original catalog stays unchanged.

| Source ID | Existing input |
| --- | --- |
| 9.1.3 | `windows_manage_cis_windows_firewall_domain_settings_display_notification` |
| 18.5.1 | `windows_manage_cis_mss_autoadminlogon` |
| 18.5.3 | `windows_manage_cis_mss_disableipsourcerouting` |
| 18.5.4 | `windows_manage_cis_mss_enableicmpredirect` |
| 18.5.5 | `windows_manage_cis_mss_keepalivetime` |
| 18.5.7 | `windows_manage_cis_mss_performrouterdiscovery` |
| 18.5.8 | `windows_manage_cis_mss_safedllsearchmode` |
| 18.5.10 | `windows_manage_cis_mss_tcpmaxdataretransmissions` |
| 18.5.11 | `windows_manage_cis_mss_warningleveltcp` |
| 18.6.8.1 | `windows_manage_cis_insecure_logons_to_smb_servers` |
| 18.6.19.2.1 | `windows_manage_cis_ipv6_disabled_components` |
| 18.10.26.1.1 | `windows_manage_cis_application_log_retention_method` |
| 18.10.26.1.2 | `windows_manage_cis_application_log_maximum_size` |
| 18.10.26.2.1 | `windows_manage_cis_security_log_retention_method` |
| 18.10.26.2.2 | `windows_manage_cis_security_log_maximum_size` |
| 18.10.26.4.1 | `windows_manage_cis_system_log_retention_method` |
| 18.10.26.4.2 | `windows_manage_cis_system_log_maximum_size` |
| 18.10.81.2 | `windows_manage_cis_allow_windows_ink_workspace` |

For example, `windows_manage_cis_application_log_maximum_size: 65536` requires
at least 65,536 KB for selected rule `18.10.26.1.2`, preserving a larger existing
value. A value outside the source limits is rejected; manage an approved
exception by explicitly skipping that rule. Reports retain the publisher bound
separately from the resolved target.

## Source-required absence

Recommendation `18.9.19.5` explicitly requires `DisableBkGndGroupPolicy` not to
exist. A present zero is not treated as absence. Approved apply removes only this
named value, preserves its key and neighboring values, and independently verifies
removal. Audit, caller check mode and unapproved apply leave the value unchanged.
The result records `expected_value: {state: absent}` and an explicit observed
`{exists, type, value}` state, so a missing value cannot be confused with a blank
string. GPO persistence remains an
owner qualification responsibility.

Microsoft documents a restart for changes to this policy to take effect
([policy reference](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-grouppolicy#disablebackgroundpolicy)).
The transaction verifies configured registry state. Coordinate an approved restart
using the existing [reboot role](../../../windows_manage_reboot/README.md) and
verify behavior after startup; that qualification is separate from these configured-state tests.

## Multi-string sets

Recommendations `2.3.10.8` and `2.3.10.12` use `REG_MULTI_SZ` lists. The first
requires exactly the three registry paths in its retained source procedure;
the second requires an explicit empty list. An absent value, scalar string or
incorrect registry type is not accepted as an empty list. Comparison ignores
case and ordering, preserving an already compliant list rather than rewriting it.
Approved apply replaces only a noncompliant named value and retains its parent
key and neighbors. Reports preserve observed existence, type and list contents;
the expected set is separate from the chosen write order.

Owned-key native tests exercise the actual source descriptors with only their
paths isolated from policy. They verify empty-list serialization, type repair,
case/order preservation, audit, check mode, approval, repeat and cleanup. They do
not qualify winning domain GPO, remote-registry access behavior or post-refresh
persistence at the real security-policy locations.

The transaction uses the vendor module's documented omitted-data representation
for a null value of the requested multi-string type. An explicit empty YAML list
can be dropped during the vendor module's list conversion (reproduced with
`ansible.windows` 3.9.2). Independent native tests require a present, empty
`REG_MULTI_SZ` after apply; a no-op module result cannot earn a passing finding.

## Certificate-padding alternatives

Recommendation `18.4.4` requires both retained source locations to contain DWORD
`1` or string `1`. Approved apply preserves either compliant type and repairs
only drifted values with DWORD `1`. Other strings, booleans, numeric types and
partial two-location success do not pass. Group evidence retains each observed
location, native type and value. Owned-key tests qualify both accepted types and
partial failure; real application compatibility, source policy locations and
GPO persistence remain separate qualification work.

## Windows LAPS platform limits

Windows LAPS password length is bounded by the Windows platform in addition to
the CIS recommendation. The role accepts `PasswordLength` values from 15 through
64 characters; values above 64 are reported as noncompliant and are not
remediated to an unsupported length.

Recommendation `18.9.26.1` requires an explicit administrator selection before
remediation. Set `windows_manage_cis_laps_backup_directory` to `0` for
assessment only, `1` for Microsoft Entra ID, or `2` for Windows Server Active
Directory. The role verifies the requested destination against the target's
native directory evidence and rejects an incompatible selection before any
write. The default value is `0`, so a full Level 1 or Level 2 execution assesses
this setting without selecting a destination automatically.

`PasswordAgeDays` is evaluated together with the selected `BackupDirectory`
value. When `BackupDirectory` is `1` (Microsoft Entra ID), the accepted password
age is 7 through 30 days. When it is `2` (Windows Server Active Directory), the
accepted age is 1 through 30 days. An absent, malformed, or unsupported backup
destination causes the password-age evidence guard to fail before any write.
Reports retain the effective lower bound and the observed backup destination.

## WinRM remote-shell safety

Recommendation `18.10.91.1` can block new remote shell sessions. When the active
Ansible connection is WinRM, the role keeps this control assessment-only even
when disruption is approved. The registry value is read and reported, but it is
not changed. Apply this rule only after establishing and verifying an alternative
management connection that remains usable after remote shell access is disabled.
