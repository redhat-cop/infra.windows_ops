# Windows Server 2022 CIS v5.1.0 coverage

This inventory covers all **408/408** recommendation identities from the supplied
2022 source, including explicit Domain Controller and Next Generation profile
exclusions. **299/299 L1 Member Server** and **371/371 L2 Member Server** recommendations
have an implementation mapping and a source-specific audit/remediation runbook.
This is **100% inventory and procedure coverage**, not 100% automated compliance.

The role currently implements **37** recommendations (nine account policies,
27 audit policies, one registry policy). The other **371** source recommendations
have runbooks: **2 publisher-manual**, **369 publisher-automated**. Of those,
**334 L2 Member Server recommendations** (including L1) remain manual or pending.
That is **260 automation-pending + 2 publisher-manual** L1 recommendations, or
**332 automation-pending + 2 publisher-manual** L2 recommendations. These include
genuine environment-dependent decisions and missing handlers.
Missing handlers are recorded as `automation_pending`, never as impossible to automate.
This PR must not be represented as complete benchmark automation.

## Source and scope

- Source: supplied `CIS_Microsoft_Windows_Server_2022_Benchmark_v5.1.0.pdf`.
- Publisher version/date: **5.1.0 / 2026-07-28**.
- SHA-256: `81b666672e34fd9b0c2e161d1c7cfe01e02efd67eeecf7639d289a5f1a0cf759`.
- All references use physical PDF pages, one higher than printed page numbers.
- The executor accepts native Windows Server **2022 / build 20348** standalone
  configuration fixtures and domain-joined Member Servers. It rejects clients and DCs.
- DC-only and Next Generation recommendations are documented but not selectable.
- Standalone evidence is unscored `AUDITED`; unknown/missing evidence does not earn PASS.
- No 2019 or 2025 source catalogs or implementations are introduced by this change.

## Coverage artifacts

[Machine-readable mapping](coverage.json) records every source ID, exact profile,
source page, publisher assessment, implementation status and runbook anchor.
The source index in the 2022 controller target independently pins the identities.
The coverage validator requires a unique, nonempty runbook for every source entry.

- [password policies](password_policies.md)
- [account lockout](account_lockout.md)
- [user rights assignment](user_rights_assignment.md)
- [security options](security_options.md)
- [system services](system_services.md)
- [windows firewall](windows_firewall.md)
- [advanced audit policies](advanced_audit_policies.md)
- [administrative templates](administrative_templates.md)
- [event log](event_log.md)
- [additional registry](additional_registry.md)

## Closing manual and pending findings

Follow the exact per-rule audit and remediation procedure. Assess changes in a
representative fixture, coordinate GPO ownership and application impact, and retain
independent effective-state evidence after refresh. An exception requires a named
owner, reason, approval, compensating controls and review/expiry date. A runbook,
profile exclusion or exception does not increase the automated pass count.

For user policies, identify the intended user population and apply the user GPO;
HKCU of the remote management account is not evidence for all users. For identity
renames and legal banners, the organization supplies the approved values. For
unimplemented deterministic policies, a verified handler and native regression
coverage are still required before changing their status to `implemented`.
