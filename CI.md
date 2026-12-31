# CI

GitHub Actions workflows are maintained in
[`.github/workflows`](https://github.com/redhat-cop/infra.windows_ops/tree/main/.github/workflows).
Integration tests run in
separate PR and daily workflows that call
[`.github/workflows/integration-suite.yml`](.github/workflows/integration-suite.yml).

| Workflow | Coverage |
| --- | --- |
| Certification | Shared collection build/import, lint, and sanity checks. |
| Docs lint | Shared collection documentation and link checks. |
| changelog | Shared fragment validation; label changes re-evaluate `skip-changelog`. |
| Linters | Collection lint checks. |
| Integration (PR) | Targets affected by the PR diff, each on its compatible affected OS versions, plus affected controller tests. |
| Integration (daily) | Every target on its declared compatible OS versions, plus controller tests, at 09:00 UTC daily; also supports manual dispatch. |

The shared certification, changelog, and docs lint callers are pinned to release
`0.0.3` of `eco-ansible-content/collections-standards`. Dependabot checks GitHub
Actions dependencies weekly. The collection's minimum supported Core version
remains 2.18; integration uses stable ansible-core 2.22.

## GitHub-hosted Windows integration

PRs to `main` and `stable-*` run
[integration.yml](.github/workflows/integration.yml).
Selection uses the merge-base diff between the PR's base and head commits, with
full Git history. Renames and deletions are included, without a changed-file API
limit. Role changes select their integration targets and indirect consumers;
test/fixture changes select that target and any tests that consume it. For
example, a .NET role change also selects updates tests, while a STIG role change
selects its Windows target and controller catalogue checks. Windows job selection
then intersects the affected OS versions with each target's declared compatibility.
It does not expand every target across every runner image.

### OS compatibility and PR version selection

[`.github/windows-integration.yml`](.github/windows-integration.yml) declares the
supported Windows Server versions for every discovered Windows target. A
2022-only target must declare `['2022']`; a 2025-only target must declare
`['2025']`. Shared targets list each version they actually support. The existing
STIG and CIS targets dispatch to the implementation for the native OS, so their
compatibility lists cover those distinct implementations without copying tests.
Compatibility is a support declaration, not evidence that the tests pass.

PR selection uses the manifest's `path_rules` to identify version-specific role,
catalogue and fixture changes. Changes under `tasks/2022/`, for example, select
2022 for affected consumers. Changes for multiple versions select their union
per target; a 2022 change in one role does not broaden another role's 2025-only
change. Shared STIG canonical handlers select their 2019/2022 consumers. Shared
dispatchers, defaults, reporting and unclassified executable paths retain all
declared compatible versions. Role and fixture dependencies are still followed.
Deleting or renaming a file uses the same OS rules as modifying it.

| Change | Windows jobs |
| --- | --- |
| Only 2022 STIG tasks, catalogue or fixtures | STIG on 2022 only. |
| Only 2025 CIS tasks, catalogue or fixtures | CIS on 2025 only. |
| Shared reporting used by 2022 and 2025 | The affected target on both supported versions. |
| Only 2019 content | Report missing 2019 infrastructure; do not substitute 2022/2025. |

No PR label or commit-message flag is required. A PR titled "2022" can still
select other versions if its diff changes code shared with them. Daily and
manual full runs ignore the diff and use the same compatibility lists: each
test runs only on its supported OS versions. OS guards inside a shared target
remain an additional check, rather than the scheduler's compatibility policy.

When adding or removing a Windows target, update `targets` in the manifest.
When adding a version-specific implementation or changing which OS versions
consume a shared handler, update `path_rules` as well. Discovery fails on
missing/stale targets, duplicate declarations, empty lists and unknown OS
versions instead of assuming compatibility. The coverage artifact and job
summary show declared support and selected versions for each affected target.

CI helper/workflow changes run the runner preflights without unrelated role
tests. Documentation-only changes select no integration jobs. Shared dependency,
runtime, plugin or integration configuration changes select the full suite;
unmapped changes and dynamic role dependencies also use full selection rather
than silently dropping affected tests. The uploaded coverage manifest records
the diff, selection, reasons and unsupported targets.

[integration-daily.yml](.github/workflows/integration-daily.yml)
runs all compatible target/OS pairs on the default branch daily and on manual
dispatch. It has no diff filter and never schedules an incompatible pair.
Daily and PR runs have separate concurrency
groups, so a PR update cannot cancel the daily run. Pushes after merge do not
trigger a second full suite; the next daily run covers the merged codebase.

GitHub supplies [`windows-2022` and `windows-2025` runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
Each target/OS combination receives a fresh runner, isolating changes to security,
services, files, and networking from other tests. The Windows matrix runs up to
four jobs concurrently and does not cancel other targets when one fails.
Azure Pipelines and Core CI provisioning are not used; no external Windows
credentials or repository secrets are required.

An Ubuntu 22.04 WSL 2 distribution provides a Linux Ansible controller on each
Windows runner. A managed Python 3.13, installed with uv in the disposable WSL
environment, supports ansible-core 2.22 independently of the system Python.
On Windows 2022, provisioning installs Microsoft's WSL 3.0.5 x64 MSI from its
fixed GitHub release URL and verifies its pinned SHA-256 before installation.
The installer runs quietly with automatic reboot disabled; installer errors or
a reboot requirement fail provisioning. Canonical's checksum-pinned Ubuntu image
is imported before the setup action configures it. Neither `wsl --update` nor
its `--web-download` variant is used, avoiding the updater discovery/download
path that returned HTTP 403/500. The WSL import helper and Galaxy installation
allow at most three attempts; role execution is never retried by these helpers.
The WSL VM is limited to 4 GB RAM and two CPUs. Its NAT gateway is the Windows
host; the controller reads `/proc/net/route` and rewrites its generated inventory
to that private address. Linux loopback is not used for the Windows connection.
WinRM uses HTTP and NTLM message encryption. A host firewall rule allows traffic
only on the WSL NAT interface from its local subnet. A
temporary local administrator account and inventory are created for the test;
the password is masked, inventories are removed, and the account is deleted after
execution. Only JUnit XML results are uploaded, never inventories or credentials.
The collection is copied into WSL's native filesystem in the required
`ansible_collections/infra/windows_ops` layout. CI installs pinned dependencies from
`collections/ci-requirements.yml` through `.github/scripts/install-ci-dependencies.sh`.
Until `ansible.windows` 3.11.0 is released, CI pins it to the upstream main commit
that provides `win_dotnet_ngen`, `win_eventlog_entry`, `win_net_adapter_feature`,
`win_netbios`, `win_pagefile`, and `win_unzip`; the project
requirements remain release-based and require `>=3.11.0`.
Integration and lint jobs use ansible-core 2.22, while certification covers
stable 2.18 through 2.22 and devel.
Runner setup supplies a compliant Administrator password for CIS and the actual
primary network adapter/DNS settings for the DNS target, preserving the working
DNS server. Adapter discovery uses default routes and interface indices and runs
only for the DNS target. The DSC v3 target installs the official 3.3.0 engine,
verifies its pinned SHA-256, and checks that it is accessible through WinRM before
testing.

The discovery job runs `ansible-test windows-integration --list-targets` against
an inventory placeholder, without contacting a target. Every target requires
an explicit compatibility declaration before it can be included in a run.
An empty or failed discovery fails CI. A compatible version without a hosted
runner is reported as unsupported rather than run on a different OS.

Before a full matrix, a file-creation preflight verifies the WSL controller and
WinRM transport on both OS images. CI-only changes run these preflights too.
Content-only PRs run the affected targets directly, without unrelated preflight
role executions. A required preflight failure blocks the Windows matrix and
fails the aggregate check. Selected controller targets run separately on Ubuntu
using `ansible-test integration --controller docker:default`. Both runners verify
the exact selected targets and reject unexpectedly broadened selections.

The STIG target also enables `all,stig_<version>_focused,stig_<version>_lockout,stig_feature_info`
where implemented. New opt-in fixtures with other tag names need corresponding
CI updates. Failed targets and missing JUnit results fail CI. The final
`Supported integration results` check requires discovery and every selected job
to succeed. Only jobs explicitly unselected by discovery may be skipped; a
skipped required job or cancelled/failed job fails the aggregate. A green PR
check validates its reported selection, not the entire collection.

## Explicit coverage limits

Reboot-dependent tests need a Windows target separate from the Actions runner.
Rebooting the runner would stop both its Actions agent and WSL controller. The
following targets are reported as unsupported, not executed or counted as passed:

| Target | Reason |
| --- | --- |
| `windows_ops_test_windows_manage_reboot` | Reboots the managed machine. |
| `windows_ops_test_windows_manage_hostname` | Reboots after a hostname change and during cleanup. |

The discovery job emits warnings, writes its coverage summary, and publishes
`integration-coverage.json` listing scheduled and unsupported target/OS pairs.
A green supported-integration check does not imply these reboot tests passed.

Windows Server 2019 is not covered because GitHub does not provide that hosted
runner image. The WSL target retains its existing check-mode default; its opt-in
real install/uninstall cycle is not enabled because it can reboot the runner and
remove the controller itself. If another test unexpectedly requires a reboot,
that job fails; CI does not override the role's reboot variables or assertions.

These limits are infrastructure gaps, not changes to the role tests. Full reboot
and WSL installation coverage requires a separately managed disposable Windows
host. CI covers existing tests; new role behavior still needs tests in its content
PR. Collection unit-version matrices and SonarCloud are not required for this
Tier 2 validated-content collection.
