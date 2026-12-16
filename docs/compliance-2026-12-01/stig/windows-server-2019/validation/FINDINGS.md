# Windows Server 2019 main validation findings — 2026-12-09

Baseline: `origin/main` at `2800db22405417327bdcb40ef0d17ca15ed62756`.
Changes are isolated on `fix/windows-2019-stig-coverage`. The user's existing
CIS worktree and the Windows 2022/2025 implementations are preserved.

| Check | Finding | Disposition |
| --- | --- | --- |
| Official publication | Fresh DISA V3R9 archive; 282 rules. XML is byte-identical to main's independent compressed fixture. | Source inventory is current. [Provenance and hashes](source.json). |
| Catalog parity | All 282 IDs, revisions, titles, severities, CCI and check/fix/reference fields match the official XML. | Source identity/text parity passes. |
| Registry semantics | All 105 current registry descriptors checked against the independent source: paths, names, types, bounds, allowed alternatives and compound runtime checks. | Controller tests pass. This is not native remediation evidence. |
| Previous-version leftovers | Unreferenced `stig_2019_v3r7.yml` remained packaged on main. | Removed from the isolated 2019 branch. |
| Main manual procedures | Main references `MANUAL_CONTROLS.md`, which does not exist. | Exact source procedures for every rule and explicit limitations now included. |
| DC execution | Main blanket-blocked all 44 DC-specific rules, including rules with supported handlers. | Applicability and handler routing now permit DC execution. Focused DC reader and certificate fixtures pass; broader context qualification remains pending. |
| Standalone audit of exact main | 172 PASS, 10 FAIL, 47 MANUAL, 53 NOT_APPLICABLE, zero ERROR; all 282 IDs emitted. | Independent before/after security snapshots matched; no security setting changed. |
| Current payload | The earlier connectivity blocker was cleared on 2026-12-15; native tests now use uniquely owned disposable 2019 clones. | See [current executed validation](VALIDATION.md#gap-closure-and-native-lab-validation--2026-12-15) for actual per-fixture results. Historical main outcomes are not inherited as qualification of changed code. |

## The ten main FAILs

| Rule | Observed finding | Implementation/action | Native status recorded 2026-12-10 |
| --- | --- | --- | --- |
| V-205630 | Reset lockout count is 10 minutes; source requires at least 15. Prior whole-policy import did not remediate it. | Bounded, single-entry security-policy writer; dependency/transition test required. | Blocked by connectivity |
| V-205631 | Legal-notice body is truncated. | Preserve the complete source banner. Replace whole-policy numeric imports and built-in renames that can truncate unrelated multiline notice data. Owned quoted/multiline preservation regressions added. | Blocked by connectivity |
| V-205672 | Deny-network right contains Guest account SID instead of Guests group SID on this standalone host. | Supported source-specific user-right setter; review active connection token before enabling guarded application. Domain-member variant needs its own fixture. | Not applied in this validation |
| V-205673 | Deny-batch right contains Guest account SID instead of Guests group SID. | Same source-bound setter and independent read-back. | Not applied in this validation |
| V-205674 | Deny-service right contains Guests; standalone source expects no accounts/groups. | Same source-bound setter; domain-account variant remains separate. | Not applied in this validation |
| V-205675 | Deny-local right contains Guest account SID instead of Guests group SID. | Same source-bound setter. | Not applied in this validation |
| V-205733 | Deny-RDP right contains Guest account SID instead of Guests group SID. | Same source-bound setter; management-access and domain variants require review. | Not applied in this validation |
| V-205865 | Early-launch driver policy is 1, which meets this 2019 source. | Correct typed membership comparison; old audit is a false FAIL. Controller regression covers allowed values. | Corrected comparison not yet audited natively |
| V-205869 | Telemetry is 1, which the 2019 source permits. | Correct typed membership comparison; preserve source-permitted 0/1. Old audit is a false FAIL. | Corrected comparison not yet audited natively |
| V-205919 | LM compatibility policy value 5 is absent. | Existing guarded registry setter; verify management authentication compatibility and independent read-back. | Not applied in this validation |

A FAIL from a read-only audit means the assessment did not meet its comparison.
It does not itself prove an Ansible write failed: no write was requested in
that audit. The two comparison defects above are distinct from genuine state
gaps. Manual and source-valid standalone N/A outcomes remain visible; N/A never
closes a DC/domain-member test.

## Coverage disposition

All 282 rules have source procedures, a result row and an assessment execution
path. The branch now contains supported remediation paths for 281 rules; the
remaining Type 1 encryption rule requires externally managed approved equipment.
Twenty-five backends retain explicit scope limits. These counts overlap and do
not establish complete native qualification or compliance.

The previous six procedure-only domain controls now have source-bound native
assessment paths. DC certificates can import an approved pinned issued PFX;
dedicated DC cleanup removes only selected unnecessary roles/products; ordinary
data-share relocation preserves and verifies data/security before deleting the
approved original; krbtgt rotation uses two explicit phases with a protected
directory receipt, replication checks and the effective ticket interval.
Type 1 classification can establish source applicability, but an equipment note
or software transport never manufactures cryptographic compliance.

Reviewed user certificate profiles, native domain-account/service rotations,
Windows LAPS and actual off-host real-time WEF delivery extend earlier partial
paths. Required owner/provider inputs remain in [decisions.md](decisions.md).
See [typed interfaces and limits](DOMAIN_AUTOMATION.md) and the current executed
validation record before enabling any disruptive operation.

There are 51 explicit DC/domain-only requirements. The broader table also tracks
winning-domain-GPO persistence for local policy handlers and mixed domain
variants (241 contexts in total). That number does not mean 241 DC-only rules.
Domain qualification is recorded separately from controller tests. The original
shared test server remains standalone; disposable clones isolate domain testing.

The [decisions table](decisions.md) identifies 95 overlapping rule-level input,
integration or guarded-deployment reviews. Human authorization, owner knowledge,
PKI/escrow endpoints and physical/network equipment choices cannot be inferred
from this VM. Missing inputs are unresolved work, not an exemption or PASS.

**Conclusion:** source and treatment accounting are 282/282. Full remediation,
all-context qualification and 100% server compliance are not established.
