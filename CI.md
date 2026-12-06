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
| Azure Windows integration | All discoverable Windows targets, including STIG, on Windows Server 2019, 2022, and 2025. |
| Azure controller integration | All controller integration targets, including STIG catalogue checks. |

The shared certification, changelog, and docs lint callers are pinned to the
commit tagged as release `0.0.3` of `eco-ansible-content/collections-standards`.
Dependabot checks GitHub Actions dependencies weekly. Shared certification
replaces the previous standalone sanity wrapper and retains its valid PR branch
filters. The collection's minimum supported Core version remains 2.18.

## Azure Windows integration

The pipeline follows the Linux agent, container, and remote Windows provisioning
model used by
[`ansible.windows`](https://github.com/ansible-collections/ansible.windows/tree/c4cd59bc8cae21dde6b1da1d81f6be6c25e7cbac/.azure-pipelines).
It discovers Windows targets separately for Windows Server 2019, 2022, and 2025
with `ansible-test windows-integration --list-targets`. The discovery job publishes
a [dynamic Azure matrix](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/phases#multi-job-configuration)
with one job per target and OS, limited to three concurrent Windows jobs. New
targets are included automatically; discovery errors and empty OS selections fail
the pipeline. Ansible-test's platform and eligibility aliases remain in effect.

Each job uses a Docker controller and a fresh Ansible Core CI-provisioned Windows
guest through WinRM using the standard Core CI provider, with
`--remote-terminate always` for cleanup. Tests that reboot, harden the system, or
change networking cannot contaminate another target's guest. A failed target
fails its job without preventing the other matrix jobs from running.
The WinRM configuration target uses HTTP with NTLM because its tests remove HTTPS
listeners; the other targets use HTTPS.

The integration controller uses stable ansible-core 2.22, which supports all three
Windows target versions. Collection dependencies are read from `galaxy.yml` and
installed into the expected `ansible_collections` layout.

Each Windows job executes `ansible-test windows-integration <discovered-target>`.
The STIG target also receives `--tags all,stig_<version>_focused,stig_<version>_lockout,stig_feature_info`
to enable the focused, lockout, and native feature fixtures where implemented;
their existing OS guards select the appropriate cases. Tags absent from a test
target do not add tests. The 2025 STIG job additionally selects
`stig_2025_assessment`, `stig_2025_runtime`, and `stig_2025_allowed_alternative`
for the native assessment, runtime evidence, and restored UAC alternative tests.
New opt-in fixtures with other tag names must be added to
the CI invocation. No commit-message flag or role variable is required to select
Windows 2022: the matrix selects the guest, and tests use OS facts for dispatch.

A separate job executes `ansible-test integration --controller docker:default`
without a target allowlist, covering the controller-only STIG catalogue tests and
future controller targets. It continues through target failures and fails the job
if any target fails. Both integration jobs publish JUnit results, and failed or
missing results fail the job. CI covers the existing test suite; adding coverage
for untested role behavior still requires tests in the corresponding content PR.

To activate the pipeline, connect this GitHub repository in the intended Azure
DevOps project and select `.azure-pipelines/azure-pipelines.yml`. The YAML uses
the `Standard` Linux agent pool and test container version `8.0.0`, matching the
reference collection. The Azure organization/project must be authorized to use
Ansible Core CI's remote Windows provisioning; copying the YAML alone does not
establish that authorization. PR triggers, pushes to `main`/`stable-*`, and a daily
scheduled run are configured.

Unit tests, shared unit-version coverage, and SonarCloud are not required for
this Tier 2 validated-content collection.
