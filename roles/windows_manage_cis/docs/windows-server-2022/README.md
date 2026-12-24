# Windows Server 2022 CIS v5.1.0 coverage

All **408/408** recommendations from the supplied 2022 source have exact identities,
profile mappings, physical PDF references and audit/remediation runbooks. Every
supported Member Server recommendation has an automated configuration assessment
or an explicit manual assessment boundary:

| Coverage | L1 Member Server | L2 Member Server including L1 |
| --- | ---: | ---: |
| Source recommendations | 299 | 371 |
| Assessment and selected remediation handlers | 237 | 299 |
| Additional automated read-only assessments | 46 | 52 |
| Manual/owner-input findings | 16 | 20 |
| Unmapped source IDs | 0 | 0 |

The remediation handlers cover nine account policies, two security options,
27 audit policies and 261 registry recommendations at L2. This update adds
configured-value remediation for 260 single-value DWORD/string recommendations
through the existing transaction. [Registry remediation](registry_remediation.md)
requires explicit disruption approval and documents selection, read-back and the
remaining domain/persistence qualification. Audit and caller check mode remain
read-only; standalone findings remain unscored. Service startup recommendations
retain their existing treatment until service-aware remediation is implemented.

The 52 remaining L2 host assessments cover 16 registry recommendations and
36 privilege assignments. They use typed native evidence, source bounds/alternatives,
complete multi-value requirements and conditional service/feature principals.
They perform no policy writes, even in apply mode. Their results remain unscored
AUDITED with a separate configuration outcome. Their feasible remediation, policy
persistence, post-restart effects and backend/domain qualification remain open work.

The two security-option writers reuse the independent effective-policy reader and
`community.windows.win_security_policy`. They require exact rule selection and
explicit disruption approval, preserve unselected settings and report only observed
changes. Native tests exercise anonymous lookup drift, actual caller check mode,
approval, apply and repeat with exact restoration. Guest enable-to-disable
transition is exercised on a disposable standalone fixture; domain GPO
placement/persistence remains an explicit qualification gap.

The 20 L2 manual controls comprise two publisher-manual recommendations, two
organization-approved account names, two approved legal-banner values, three
organization-defined firewall log destinations and eleven user-policy controls
requiring an explicit user population/GPO scope. These decisions cannot be inferred
from the remote management account or a nonempty registry string. All have specific
audit/remediation procedures, an owner and evidence requirements. Manual findings
remain unresolved rather than receiving automated compliance credit. These are current
finding classifications; requiring approved inputs does not make the technical
changes inherently manual. Input-driven automation remains open where feasible.

The other **37** source recommendations are outside the executor's Member Server
profiles (DC-only or Next Generation). They are documented with explicit exclusions;
they are not silently counted as implemented or compliant.

## Source and scope

- Source: supplied `CIS_Microsoft_Windows_Server_2022_Benchmark_v5.1.0.pdf`.
- Publisher version/date: **5.1.0 / 2026-07-28**.
- SHA-256: `81b666672e34fd9b0c2e161d1c7cfe01e02efd67eeecf7639d289a5f1a0cf759`.
- All references use physical PDF pages, one higher than printed page numbers.
- The executor requires native Windows Server **2022 / build 20348**, and a member
  or standalone domain role. Clients and DCs are rejected.
- Standalone evidence remains unscored; absent/malformed evidence never earns PASS.
- No 2019/2025 source catalogs or implementations are introduced by this change.
- Full benchmark automation/qualification remains false. Coverage means each source
  requirement is addressed, not that all hosts pass or all remediations are automated.

The runbooks and coverage mapping ship with the collection under
`roles/windows_manage_cis/docs/windows-server-2022/` on the controller. Report
documentation references are relative to that collection root.

## Coverage artifacts

[Machine-readable mapping](coverage.json) records each source ID, exact profile,
source page, publisher assessment, implementation status and runbook anchor. The
independent source index verifies all identities and the audit/remediation excerpts;
reviewed descriptors separately pin the native assessment mappings.

- [Password policies](password_policies.md)
- [Account lockout](account_lockout.md)
- [User rights assignment](user_rights_assignment.md)
- [Security options](security_options.md)
- [System services](system_services.md)
- [Windows firewall](windows_firewall.md)
- [Advanced audit policies](advanced_audit_policies.md)
- [Administrative templates](administrative_templates.md)
- [Event log](event_log.md)
- [User configuration](additional_registry.md)

## Evidence and exceptions

Retain the operator, target, benchmark version, timestamp, before/after effective
policy, approval/exception reference and independent post-change audit. Exceptions
need a named owner, reason, compensating controls and review/expiry date. A procedure,
profile exclusion or exception does not increase the automated pass count.

User policies require the intended user population and an approved user GPO; HKCU
of the WinRM account cannot establish policy for other users. Identity names, legal
text and log destinations require approved organizational values. Read-only host
assessments and registry transactions report configured state; the policy owner confirms successful application
and persistence, including LAPS backend prerequisites and restart-dependent settings.

Microsoft references clarify native representations used by the assessment reader:
[cached-logon REG_SZ representation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/cached-domain-logon-information),
[user-right privilege constants](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/user-rights-assignment),
and [security-template layout](https://github.com/microsoft/BaselineManagement/blob/main/tests/samples/GptTmpl.inf).
