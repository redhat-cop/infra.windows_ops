# Windows Server 2022 STIG coverage progress — PR #117

This is the 2022-only implementation checkpoint. It supersedes the implementation status in the pre-fix audit at `42e8972`; that audit remains historical evidence. All **277/277** official V2R11 rules have an explicit treatment path and source-specific manual responsibilities. This does not mean the standalone server passes every control.

| Done | Item | Evidence / remaining work |
|---|---|---|
| [x] | Exact current source inventory | All 277 IDs, revisions, titles, severities, CCIs and complete check/fix instructions match the independent DISA V2R11 fixture. |
| [x] | Automated remediation paths | 276 rules have machine remediation paths, with required owner inputs. Classified Type 1 cryptography has automatic discovery plus mandatory physical/authority procedures. |
| [x] | Manual responsibilities | [Per-rule guide](manual-configuration.md) covers all 277 rules; [owner decisions](decisions.md) and [input schemas](automation-inputs.md) identify required inputs. |
| [x] | V-254465 required account-policy binding | `LSAAnonymousNameLookup` accepted; actual production parameter-binding regression passes on native PowerShell. Apply/read-back/idempotence qualification is below. |
| [x] | V-254250 complete local-volume scope | Removable/unknown/unlettered local volumes retained; source EFI/recovery exceptions bounded. Native production-reader scope regressions pass. Owned VHD conversion qualification is below. |
| [x] | Controller and static checks | 636 successful tasks on each Core 2.18/2.22; both raw JUnit reports zero failures/errors; 23 sanity checks on each; 56-script PowerShell analysis and production lint pass. |
| [x] | Final printer/password reader checks | Native 126-task run, zero failed/unreachable, 24 scope/binding and 15 production rotation-decision cases pass; no security mutations. |
| [x] | Full native source audit and nonmutation evidence | All 277 findings recorded in expanded-v5; security snapshots match and reports were removed. Its earlier printer error is corrected by a separate native current-reader check. See execution.json for exact snapshot limits. |
| [ ] | Complete native remediation qualification | 1,799 successful tasks before an application-password fixture assertion failed. Both requested bug regressions, transcription, account flags, firewall, profiles and existing policy fixtures passed; original security state and owned-resource cleanup were verified. The corrected standalone retest passed V-254242 check/apply/read-back/no-op, then failed the V-254243 departure-triggered credential write; owned cleanup passed. This separate standalone follow-up remains open. |
| [ ] | Domain/member/DC qualification | 65 domain-related rows remain separately marked pending; existing VMs stay standalone. See [domain matrix](domain-validation.md). |
| [ ] | External service / physical qualification | Owner-approved archive/collector, PKI, encryption recovery, firmware and Type 1 contexts are required; no fabricated passes. |
| [ ] | Current PR #117 CI acceptance | At fb2bd44 static/certification/controller checks pass, but 16 native matrix jobs and the result summary fail. The 2022 STIG job timed out at 50 minutes. A 2022-only timeout adjustment is pending fresh CI; unrelated role failures and separate native qualification remain open. |

[Full 277-rule table](RESULTS.md) · [Machine-readable execution receipt](execution.json).
