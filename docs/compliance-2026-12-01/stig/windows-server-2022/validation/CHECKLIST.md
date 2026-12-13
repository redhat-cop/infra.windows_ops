# Windows Server 2022 STIG progress - PR #117

Implementation coverage and execution qualification are separate. All 277 V2R11 rules retain automation and documented human responsibilities; Type 1 cryptography requires approved physical equipment and authority procedures.

| Done | Item | Evidence / remaining work |
|---|---|---|
| [x] | Exact source inventory | 277 IDs, revisions, titles, severities, CCIs and complete check/fix instructions match the independent DISA fixture. |
| [x] | Existing category layout | The seven category files contain their actual implementations. Shared rule applicability/result handling and reusable comparisons remain small helpers. |
| [x] | Preserve remediation and safety | All 49 category/kind payloads retain their task parameters. Existing read-back, error handling, secret protection and restoration assertions are retained. |
| [x] | Remove duplicated documentation | Official instructions are maintained in the catalog; 41 responsibility descriptions serve the complete 277-rule index. Historical raw execution dumps are excluded from the change. |
| [x] | Requested bug regressions retained | V-254465 accepts LSAAnonymousNameLookup; V-254250 includes removable/unlettered local volumes and bounded EFI/recovery exceptions. |
| [x] | Consolidated controller tests and static checks | Core 2.18/2.22: 825 current 2022 and 244 unchanged 2019 regression cases per core, zero raw JUnit failures/errors. All 23 non-PowerShell sanity checks pass on both cores. Production/Python lint and nine CI wrapper tests pass. All 52 production PowerShell helpers are unchanged from the analyzed payload. |
| [ ] | Consolidated native target | Fresh apply/read-back/idempotence and strict restoration qualification required. The previous payload passed 9,260 raw JUnit cases with zero failures/errors. |
| [ ] | Domain/member/DC qualification | Matching disposable member, writable-DC, multi-DC and RODC fixtures are unavailable. Existing VMs remain standalone. |
| [ ] | External service / physical qualification | Approved archive/collector, PKI, recovery, firmware and Type 1 contexts remain required. |
| [ ] | Current-head PR CI | Every required check must complete on the delivered revision. |

[277-rule table](RESULTS.md) - [Manual responsibilities](manual-configuration.md) - [Input schemas](automation-inputs.md) - [Owner decisions](decisions.md) - [Domain test matrix](domain-validation.md).
