# CI

GitHub Actions workflows for `infra.windows_ops` are maintained in
[`.github/workflows`](https://github.com/redhat-cop/infra.windows_ops/tree/main/.github/workflows).

| Workflow | Coverage |
| --- | --- |
| Certification | Shared collection build/import, lint, and sanity checks. |
| Docs lint | Shared collection documentation and link checks. |
| changelog | Shared changelog fragment validation; `skip-changelog` re-evaluates on label changes. |
| Windows integration | Existing file-creation role integration target on a disposable Windows Server 2022 runner. |
| Linters | Existing collection lint checks retained during migration. |

The shared certification, changelog, and docs lint callers are pinned to the
commit tagged as release `0.0.3` of `eco-ansible-content/collections-standards`.
Dependabot checks GitHub Actions dependencies weekly.
The shared certification caller replaces the previous standalone sanity wrapper;
its valid pull-request branch filters are retained.

## Windows integration

The integration job uses a GitHub-hosted Windows Server 2022 target and an Ubuntu
24.04 WSL 1 controller on the same disposable runner. It generates a temporary
local administrator account and WinRM inventory, uses NTLM message encryption,
and removes the account and inventory afterward. It needs no persistent runner,
repository secrets, or external Windows environment.

The job selects and executes
`windows_ops_test_windows_manage_file_create` with `ansible-test windows-integration`.
That existing target exercises directory creation, idempotency, and file creation,
verifies the Windows filesystem, and cleans up its test directory. The controller
runs ansible-core 2.18, matching the collection's declared minimum.

This is a smoke test of one role, not the full Windows integration suite.
Other targets can change networking, reboot, or apply security hardening and must
be run in a suitable dedicated environment as described in `CONTRIBUTING.md`.

Unit tests, shared unit-version coverage, and SonarCloud are not required for
this Tier 2 validated-content collection.
