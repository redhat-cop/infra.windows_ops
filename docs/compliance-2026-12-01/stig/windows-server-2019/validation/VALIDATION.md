# Windows Server 2019 executed validation

Source verified 2026-12-09; local validation completed 2026-12-10.
Baseline `origin/main`: `2800db22405417327bdcb40ef0d17ca15ed62756` (upstream
head rechecked). Branch: `fix/windows-2019-stig-coverage`. Implementation is in
an isolated worktree. The initial controller/native tables below record the
2026-12-10 state. Current results are in [2026-12-15 validation](#gap-closure-and-native-lab-validation--2026-12-15);
the earlier connectivity blocker has cleared. Broader domain/provider qualification
remains incomplete, and historical audit outcomes are not inherited by changed code.

## Controller validation

| Check | Environment | Executed result |
| --- | --- | --- |
| Catalog/source and comparison suite | Core 2.18.20 / Python 3.12 | PASS: 263 successful tasks, zero failed/unreachable |
| Coverage, selection, input guards and OS routing suite | Core 2.18.20 / Python 3.12 | PASS: 394 successful tasks, zero failed/unreachable |
| Source-bound extension and production-script regressions | Core 2.18.20 / Python 3.12 | PASS: 45 successful tasks, zero failed/unreachable |
| Same three suites | Core 2.22.1 / Python 3.13 | PASS: 263 / 394 / 45 successful tasks, zero failed/unreachable |
| Production Ansible lint, including affected test fixtures | Project production profile | PASS: 134 files, zero violations |
| Final cleanup-order-only fixtures | Project production profile | PASS: both restoration attempts precede independent state assertions |
| Python validation tools | flake8 7.3.0 | PASS |
| Every 2019 production PowerShell script | macOS pwsh, PSScriptAnalyzer 1.21.0, unchanged Ansible pslint harness/settings/custom LiteralPath rule | PASS: 44 scripts, zero findings |
| PowerShell parser | Production plus extension test scripts | PASS: 49 files |
| Applicable sanity checks excluding pslint | Core 2.18 | PASS; pslint independently executed above |
| Applicable sanity checks excluding pslint | Core 2.22 | PASS; compile on unavailable Python 3.15 skipped, current Python 3.13 exercised; pslint independently executed |
| Foreign-OS source isolation | All 23 baseline paths containing 2022 or 2025 | Byte-identical; shared routing regression covers 384 OS/category combinations |

Expected invalid-input cases are deliberately rescued and asserted. They are
not unexpected failures or live integration passes. Structural/input/controller
checks do not establish native policy application, effective GPO precedence,
provider behavior or reboot persistence.

Reproduce the controller suites from the collection root:

```sh
ansible-test integration \
  windows_ops_test_stig_2019_catalog \
  windows_ops_test_stig_2019_extensions \
  windows_ops_test_stig_2019_coverage --docker default
```

The actual local commands used `--local` inside the existing isolated container,
with separate Core 2.18 and 2.22 environments. [Payload identities](tested-payload.json)
record the frozen source and the later cleanup-order-only fixture changes.

## Native validation

| Payload | Operation | Result |
| --- | --- | --- |
| Exact main | Full 282-rule read-only audit on native standalone Windows 2019, build 17763 / DomainRole 2 | COMPLETE: 172 PASS, 10 FAIL, 47 MANUAL, 53 NOT_APPLICABLE, zero ERROR |
| Exact main | Independent before/after security snapshots, complete ID set and finding mutation flags | PASS: snapshots equal; 282 unique IDs; no changed security findings |
| Exact main | Owned temporary report directory creation, fetch, deletion and independent deletion verification | PASS |
| Changed 2019 payload | Native extension/account/firewall/standalone tests | BLOCKED: WinRM timed out at the initial OS-fact request, before fixture mutations |
| Changed 2019 payload | Full fresh audit and actual remediation qualification | NOT EXECUTED: waiting for connectivity; no inheritance of main's compliance outcomes |
| Domain member / DC | All required domain variants and winning-GPO/reboot persistence | PENDING FIXTURES: current VM remains standalone |

The host controller's WinRM and SSH TCP probes also timed out, confirming that
this was not solely a container route problem. Inventory entries were neither
changed nor removed. No domain join, promotion or blanket hardening was attempted.
Private audit evidence remains outside the repository; public rows copy only
rule outcome statuses, not host identifiers or credentials.

The retained 2026-12-10 rerun plan was to use the native integration target with the approved
2019 inventory and the tags `stig_2019_extensions`, `stig_2019_standalone`,
`stig_2019_coverage` and `stig_2019_focused`. Verify build/role first, retain exact
before/after states, check-mode nonmutation, actual read-back, idempotence and
cleanup receipts, and to run the full source-bound audit serially after mutating
fixtures restored their state. Subsequent executed fixtures and their remaining
qualification limits are recorded in the dated 2026-12-15 section below.

## Runner issues and source exception

The Linux PowerShell analyzer process exited SIGILL and returned no JSON; that
run is recorded as failed tooling. The same pinned 1.21.0 analyzer and unchanged
Ansible harness ran successfully on macOS against every production script.
No empty analyzer output was accepted as PASS.

The official DISA check/fix text contains six smart-quote lines. The generated
`manual-configuration.md` preserves that text verbatim. The sole sanity exception
in `tests/sanity/ignore-2.18.txt` through `ignore-2.23.txt` is `no-smart-quotes`
for that exact document (including the CI devel 2.23 matrix). Source parity and anchored manual-procedure checks
continue to verify every rule; no production code is excluded. The exact same
source document retains DISA trailing spaces and its final separator line;
`.gitattributes` excludes only that file from Git end-of-line/end-of-file
whitespace warnings. Other files retain the default whitespace checks.

An initial sanity attempt raced the linter's temporary `.ansible/.lock` cache.
The completed linter cache was moved out of the isolated Git-less runtime before
rerunning sanity. This did not alter production source.

## Windows Server 2019 scope cleanup — 2026-12-14

Rechecked against main `7e49c9c67ebf25b06fd04fec771ebdbeac6ae110`.
Removed the unrelated CI, WinRM, locale and 2022 feature-loop changes and the
duplicate cross-role changelog. The remaining shared-file edits support only
the 2019 implementation, fixtures, dependencies and source-document exceptions.

The 2019 initialization wrapper prepares the catalog, applies selected account
policies and assesses security prerequisites in the original 2019 category order. Direct `2019/prepare.yml`
callers retain their validation-only behavior. The 2019 manual-procedure link
and test fixtures remain version-scoped. Textual merges with the current heads
of PRs #117 and #122 succeeded without changing their 2022/2025 implementation
files; the merged dispatchers also passed all 384 OS/category route cases.

Executed in a separate, resource-limited container, with the checkout mounted
read-only and the test payload copied into the container:

- Core 2.18.20 / Python 3.12 and Core 2.22.1 / Python 3.13: all three 2019
  controller targets passed (catalog 263, coverage 394, extensions 45 successful
  tasks on each core; zero failed/unreachable tasks). Deliberate negative cases
  were rescued and asserted.
- Repository YAML and Python linters passed. Production Ansible lint passed on
  the affected dispatchers, fixture defaults and their included task files
  (33 files, zero violations).
- All 62 remaining CI Python helper tests passed; four tests belonging to the
  removed generic WinRM change are no longer part of this PR.
- All 282 source identities/instructions and manual-procedure rows validated.
- The 384 OS/category routing cases passed on both cores, and all 256 Windows
  2022/2025 category routes exactly matched main.

This rerun adds controller evidence only. Native 2019 remediation, persistence,
restoration and domain qualification remain subject to the limitations above.
The original frozen-payload hashes are retained; cleanup-file identities are
recorded separately in `tested-payload.json`.


## PR review fixes — 2026-12-14

The review fixes use the internal per-control audit decision throughout 2019
handlers, preserve V-205647 as MANUAL pending independent certificate review,
continue both owned identity cleanup attempts, and correct BitLocker no-op and
pending firmware change reporting. FIM deployment rejects a running owned task.
Firmware uses independently read pending settings, avoids repeated writes and
records an explicitly approved reboot separately from configuration changes.

Executed in a new dedicated container without modifying the existing test
container or another agent's checkout:

- Core 2.18.20 / Python 3.12 and Core 2.22.1 / Python 3.13: catalog, coverage and
  extensions passed (263 / 394 / 47 successful tasks per core, zero failed or
  unreachable tasks). Deliberate negative cases were rescued and asserted.
- The extension suite executed 20 production-task scenarios with native I/O
  doubled: real extra-vars precedence, audit/check-mode nonmutation, apply and
  idempotency, running-FIM refusal, pending BIOS/Secure Boot read-back,
  rejected/unretained controller writes, approved reboots and injected failures
  of each owned identity cleanup step. No live Windows security setting changed.
- The production-script regressions exercised four unresolved PKI mapping cases
  and ten BitLocker apply/check-mode cases, including in-progress no-op behavior.
- Applicable non-PowerShell sanity passed on both cores; production Ansible lint,
  repository YAML lint and Python style checks passed.
- The Linux PowerShell sanity harness returned no JSON and was not counted as
  passing. The unchanged Ansible harness/settings/custom LiteralPath rule with
  PSScriptAnalyzer 1.21.0 passed on macOS for both changed production scripts and
  the new PowerShell regression fixture, with zero findings.

These results provide controller and mocked-boundary regression evidence.
Native Windows 2019 remediation, domain/GPO persistence, firmware, recovery and
external-provider qualification remain outstanding. The prior native WinRM
blocker was not re-probed, and no shared live host was modified. Historical
payload records remain intact; `review_fixes_2026_12_14` in `tested-payload.json`
identifies the changed files for this rerun.


## Gap closure and native lab validation — 2026-12-15

The source remains the independent DISA V3R9 publication (282 rules). The previous
six procedure-only domain controls now have native assessment paths; five also
have guarded remediation. Classified-network Type 1 encryption remains an
external equipment requirement and never passes from an equipment note or a
software TLS/IPsec substitute. Reviewed user certificate profiles, domain/service
credential rotation, Windows LAPS and verified real-time forwarding extend the
other backend paths. [Typed interfaces and prerequisites](DOMAIN_AUTOMATION.md)
distinguish implementation from owner decisions and executed qualification.

Native testing uses two uniquely owned, freshly customized Windows Server 2019
clones, build 17763 / Windows PowerShell 5.1. One hosts an isolated disposable
forest. The other is tested standalone before any domain join. The original
2019 server, the other agent's 2025 server, checkout and container are preserved.
Temporary inventory and credentials remain outside the repository. WinRM NTLM
management uses message encryption; AD operations use a credential-bearing
explicit domain logon.

Executed native results at this stage:

| Fixture | Executed result | Scope |
| --- | --- | --- |
| Owned DC application account | PASS: 117 tasks, zero failed/unreachable | Actual check/apply/no-op, protected receipt, independent authentication, exact owned OU/account/receipt cleanup and unchanged built-in password timestamps |
| DC providers and effective ticket policy | PASS: 114 tasks, zero changed/failed/unreachable | Seven source-bound native readers, actual merged KDC lifetime export, protected-receipt refusal and unchanged native krbtgt timestamp; no password reset |
| Synthetic server certificate import | PASS: 97 tasks, zero failed/unreachable | Native check/apply/no-op, multi-name certificate, private-key presence, exact original store restoration and deletion of owned keys/encrypted PFX artifacts; V-205645 presence only, no DoD/ECA issuer qualification |
| Full standalone read-only audit | COMPLETE: 189 PASS, 17 FAIL, 18 MANUAL, 58 NOT_APPLICABLE, zero ERROR | All 282 canonical IDs, independent JSON/HTML provenance/outcome assertions and equal before/after security snapshots |

The 17 audit FAILs are observed policy findings on the disposable fixture. The
role did not perform blanket hardening during the audit. These current-payload
outcomes are separate from the preserved historical exact-main audit.

Native tests exposed and closed two defects before the successful reruns:
PowerShell's member-name `ForEach-Object` suppresses even property reads under
`WhatIf`, and the shared-printer WMI provider fails when a hardened server has
its spooler disabled. Explicit read-only projections now retain check-mode
identity/endpoint validation. A disabled spooler with no configured machine
queues is N/A; unresolved stopped queues remain MANUAL, and unexpected active
provider failures remain errors. Audit never starts the spooler.

The krbtgt workflow reads merged effective policy on every writable DC before
phase two, enforces the longest finite ticket/service lifetime (at least ten
hours), persists intent before reset and refuses an uncertain interrupted reset.
Controller regressions cover a longer winning policy on only the second DC,
unavailable policy, concurrent state, untrusted ownership/write permissions and
interrupted resets. The fresh native domain validates reads and refusal only;
its account is not artificially aged or reset to manufacture two-phase evidence.

Forwarding requires an enabled destination, the approved HTTPS listener, a
healthy per-source heartbeat, an actual Application probe and an exact native
Security event matched on the collector. Only a Security payload digest is
transferred for comparison. Probe generation waits for source registration so
future-only subscriptions cannot drop a pre-registration test event. Controller
regressions reject Application-only success and unregistered probe emission.
LAPS compares current native password age with successful backup/reset evidence
for that password version, rejects stale evidence and rereads native state after
policy processing to avoid requesting a duplicate reset.

Remaining provider, topology, GPO/reboot, recovery and physical qualification is
tracked explicitly in the ledger. Successful focused fixtures do not establish
all-context qualification, real DoD/ECA issuance, production escrow/restore,
firmware/TPM behavior or a completed native two-reset krbtgt drill. No fixture or
operator note changes those pending items to PASS.

The native standalone fixtures also exposed two remediation defects: authentication
attempts made by the generic password module during check mode could increment bad
password counters, and .NET retained inherited ACE flags in memory after protecting
a share DACL. Local rotation now uses a SID-bound native reset without authentication;
NTFS restriction materializes the protected DACL before narrowing its allow entries.
The regressions inspect bad-logon counters, native permission read-back, owner and
deny-entry preservation. Failed exploratory runs are not counted as successful
fixture executions.

The native audit retained aggregate outcomes rather than a complete exported
per-rule outcome artifact. The ledger points to that aggregate explicitly; it does
not invent current per-rule results or replace the historical baseline audit.

Final focused native results: standalone/account/firewall/policy/feature fixtures 1285 successful tasks; LAPS backup/recovery 145; HTTPS forwarding 146; zero failed or unreachable hosts. LAPS recovery authenticates with the actual AD-recovered local password; forwarding independently verifies both Application and Security events on the collector. These synthetic disposable-domain fixtures do not qualify production PKI, escrow, equipment or all GPO variants.

Final controller targets pass on Core 2.18.20 and 2.22.1: 263 / 394 / 52 successful tasks. Applicable sanity passes on both cores, all 65 inline PowerShell blocks parse, and all 52 production plus 11 controller PowerShell scripts pass the unchanged analyzer harness with zero findings. The 23 Windows 2022/2025 paths are byte-identical to latest main.

Both uniquely owned disposable lab VMs were destroyed after the fixtures, with UUID, instance UUID and ownership annotation checks. Their absence and the original source VM's preserved identity/running state were independently verified. Lab credentials and private inventories were removed.
