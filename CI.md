# CI

GitHub Actions workflows are maintained in
[`.github/workflows`](https://github.com/redhat-cop/infra.windows_ops/tree/main/.github/workflows).
Windows integration is defined in
[`.azure-pipelines/azure-pipelines.yml`](https://github.com/redhat-cop/infra.windows_ops/blob/main/.azure-pipelines/azure-pipelines.yml).

| Workflow | Coverage |
| --- | --- |
| Certification | Shared collection build/import, lint, and sanity checks. |
| Docs lint | Shared collection documentation and link checks. |
| changelog | Shared changelog fragment validation; label changes re-evaluate `skip-changelog`. |
| Linters | Existing collection lint checks retained during migration. |
| Azure Windows integration | Existing file-creation role target on Windows Server 2019, 2022, and 2025. |

The shared certification, changelog, and docs lint callers are pinned to the
commit tagged as release `0.0.3` of `eco-ansible-content/collections-standards`.
Dependabot checks GitHub Actions dependencies weekly. Shared certification
replaces the previous standalone sanity wrapper and retains its valid PR branch
filters. The collection's minimum supported Core version remains 2.18.

## Azure Windows integration

The pipeline follows the Linux agent, container, and remote Windows provisioning
model used by
[`ansible.windows`](https://github.com/ansible-collections/ansible.windows/tree/c4cd59bc8cae21dde6b1da1d81f6be6c25e7cbac/.azure-pipelines).
It runs three matrix jobs, targeting Windows Server 2019, 2022, and 2025 through
WinRM HTTPS. Each job uses a Docker controller and an Ansible Core CI-provisioned
Windows target using the standard Core CI provider, with
`--remote-terminate always` for cleanup.

The integration controller uses stable ansible-core 2.22, which supports all three
Windows target versions. Collection dependencies are read from `galaxy.yml` and
installed into the expected `ansible_collections` layout.

Each matrix job executes
`ansible-test windows-integration windows_ops_test_windows_manage_file_create`.
That existing target verifies directory creation, idempotency, and file creation,
then removes its test directory. JUnit results are published, and missing test
results fail the job. This is a smoke test of one role, not the full Windows suite.
Other targets can change networking, reboot, or apply security hardening; use a
suitable dedicated environment as described in `CONTRIBUTING.md`.

To activate the pipeline, connect this GitHub repository in the intended Azure
DevOps project and select `.azure-pipelines/azure-pipelines.yml`. The YAML uses
the `Standard` Linux agent pool and test container version `8.0.0`, matching the
reference collection. The Azure organization/project must be authorized to use
Ansible Core CI's remote Windows provisioning; copying the YAML alone does not
establish that authorization. PR triggers, pushes to `main`/`stable-*`, and a daily
scheduled run are configured.

Unit tests, shared unit-version coverage, and SonarCloud are not required for
this Tier 2 validated-content collection.
