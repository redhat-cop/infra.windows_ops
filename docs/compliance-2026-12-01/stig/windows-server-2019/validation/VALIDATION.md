# Windows Server 2019 executed validation

Source verified 2026-12-09; local validation completed 2026-12-10.
Baseline `origin/main`: `2800db22405417327bdcb40ef0d17ca15ed62756` (upstream
head rechecked). Branch: `fix/windows-2019-stig-coverage`. Implementation is in
an isolated worktree. Draft PR delivery retains the blocked native and pending
domain qualification status; this work is not merged or qualified for all contexts.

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

When connectivity returns, use the native integration target with the approved
2019 inventory and the tags `stig_2019_extensions`, `stig_2019_standalone`,
`stig_2019_coverage` and `stig_2019_focused`. Verify build/role first, retain exact
before/after states, check-mode nonmutation, actual read-back, idempotence and
cleanup receipts. Run the full source-bound audit serially after mutating
fixtures have restored their state. Domain tests remain separately pending.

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
