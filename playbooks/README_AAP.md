# AAP qualification runbook

Use this runbook to qualify `infra.windows_ops` on Ansible Automation
Platform 2.7. It covers the three required profiles:

- `windows-server-stig`
- `windows-server-cis-l1`
- `windows-server-cis-l2`

The individual assessment contracts are authoritative. Read both of them before
changing job-template variables:

- [CIS assessment pipeline](README_CIS.md)
- [Native DISA SCC assessment](README_SCC.md)

The runbook also documents the export, selective remediation, lifecycle, and
artifact-inspection workflows used to retain qualification evidence.

This is a qualification procedure, not a production hardening guide. Every
assessment must remain audit-only unless a separate, approved remediation
workflow is being tested.

## Prerequisites

1. A clean AAP organization for qualification.
2. Network access from the execution environment to the selected Windows
   hosts and, unless SCC content is pre-staged, to the pinned DISA artifact
   URLs.
3. Windows credentials stored in AAP.
4. A project that points to this collection repository and is pinned to an
   immutable commit or tag.
5. Built and published profile-specific execution environments that do not
   bundle a duplicate copy of `infra.windows_ops`.
6. At least one reachable supported Windows Server Member Server for each
   advertised OS version: 2019, 2022, and 2025.
7. A dedicated domain-controller fixture only when STIG domain controls are in
   scope. The CIS pipeline rejects domain controllers and workstations.
8. An existing private, persistent evidence volume or an HTTPS compliance
   ingestion endpoint that can retain and export findings.
9. Reviewed CIS recommendation metadata from an approved source, accessible to
   the CIS execution environment, that matches each active benchmark name,
   version, and PDF SHA256.

## 1. Pin the collection and install it twice

1. Pin the AAP project to an immutable commit or tag. Do not qualify against a
   moving branch such as `main`.
2. Sync the project.
3. Let AAP install the collection and its dependencies from
   `collections/requirements.yml` into the selected execution environment.
4. Run the same installation a second time.
5. Verify that the second run is idempotent and does not create duplicate
   resources.

AAP processes `collections/requirements.yml` before a job run. If a collection
is also installed in the execution environment, the copy from the project's
requirements file takes precedence regardless of version. This is documented
by
[Red Hat for AAP 2.7](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.7/develop-ref_projects_collections_support).
For that reason, the compliance EEs intentionally omit `infra.windows_ops`;
the project revision is the authoritative source.

Record both installation job IDs, the project revision, and the output of:

```bash
ansible-galaxy collection list infra.windows_ops
```

Retain the reported collection version and installation path as evidence of
the collection revision actually loaded by the job.

## 2. Build and publish the three execution environments

Build a separate execution environment for each profile:

- `extensions/patterns/compliance_stig/exec_env/execution-environment.yml`
- `extensions/patterns/compliance_cis_l1/exec_env/execution-environment.yml`
- `extensions/patterns/compliance_cis_l2/exec_env/execution-environment.yml`

The profile EEs intentionally do not bundle `infra.windows_ops`. AAP installs
the collection from the pinned project at runtime, eliminating ambiguity about
which source the job loaded.

For each image:

1. Build it with `ansible-builder`.
2. Push it to the approved registry.
3. Import it into AAP.
4. Record the immutable image digest.
5. Verify that the three EEs are distinct and discoverable.
6. Verify that the SCC EE contains `unzip` and `zipinfo`, as required by
   [`README_SCC.md`](README_SCC.md).

## 3. Collect mandatory profile inputs

### CIS Level 1 and Level 2

For each CIS job template, provide:

- `cis_level`: `1` or `2`.
- `compliance_target_hosts`: an inventory group or pattern.
- `cis_rules_metadata_files`: an OS-to-path mapping for every OS represented
  in the selected inventory. Obtain each reviewed JSON/YAML file from the
  approved CIS benchmark source or your organization's approved internal
  mirror. Record the benchmark name, version, PDF SHA256, and review approval
  for every file. Do not use placeholder paths or unreviewed exports.
- Either an existing private `cis_evidence_dir`, or the secure-ingestion set
  `backstage_api_url`, `scan_id`, and `ingest_token`.

When using `cis_evidence_dir`, mount a private, persistent volume at that
path and ensure the job can create child directories and write files. Do not
rely on the ephemeral container filesystem for qualification evidence. The
parent directory must already exist before the job starts.

For ingestion-only CIS runs, omit `cis_evidence_dir`, provide the ingestion
inputs, and retrieve the CFF output after the job by querying the ingestion
service's documented scan-state or export API with the same `scan_id` and
authorized token.

For example, provide non-secret assessment inputs through AAP extra vars or a
survey:

```yaml
cis_level: 1
compliance_target_hosts: windows
cis_rules_metadata_files:
  '2019': /runner/project/rules/cis_windows_2019.yml
  '2022': /runner/project/rules/cis_windows_2022.yml
  '2025': /runner/project/rules/cis_windows_2025.yml
cis_evidence_dir: /runner/artifacts/cis-evidence
```

Set `cis_level: 2` for the cumulative Level 2 template. If ingestion is used,
store the token only in an approved AAP credential or Vault-backed input.

### STIG

For the STIG job template, provide:

- `compliance_target_hosts`: an inventory group or pattern.
- `scc_evidence_dir`: an existing private, persistent parent used to retain
  result XML and provenance for qualification evidence.
- If secure ingestion is in scope, also provide `backstage_api_url`,
  `scan_id`, and `ingest_token` through approved AAP credentials.
- Pre-staged pinned SCC content, or network access to the pinned DISA artifact
  URLs used by the default download path.
- Optional `scc_rules_metadata_files` when reviewed impact metadata is
  required by the qualification plan.

For example:

```yaml
compliance_target_hosts: windows
scc_evidence_dir: /runner/artifacts/scc-evidence
```

For offline SCC qualification, follow the `scc_offline`, `scc_bundle_path`,
and benchmark ZIP requirements in [`README_SCC.md`](README_SCC.md). Do not
substitute an unpinned scanner or benchmark.

## 4. Create profile-specific assessment job templates

Create three job templates:

| Profile | Playbook | Execution environment |
| --- | --- | --- |
| STIG | `playbooks/run_scc.yml` | STIG EE |
| CIS Level 1 | `playbooks/run_cis.yml` | CIS Level 1 EE |
| CIS Level 2 | `playbooks/run_cis.yml` | CIS Level 2 EE |

For each template:

1. Prompt for the inventory.
2. Prompt for credentials.
3. Provide the mandatory profile inputs from section 3.
4. Use the matching profile-specific EE.
5. Keep assessment defaults audit-only.
6. Do not enable remediation.
7. Verify that profile, framework, benchmark version, level, scanner, and
   certification metadata are populated correctly.

## 5. Define objective benchmark acceptance values

Use this matrix when evaluating assessment metadata:

| Profile | Windows Server | Expected assessment benchmark |
| --- | --- | --- |
| CIS Level 1 | 2019 | CIS Member Server Benchmark v5.0.1, Level 1 |
| CIS Level 2 | 2019 | CIS Member Server Benchmark v5.0.1, cumulative Level 2 |
| CIS Level 1 | 2022 | CIS Member Server Benchmark v5.1.0, Level 1 |
| CIS Level 2 | 2022 | CIS Member Server Benchmark v5.1.0, cumulative Level 2 |
| CIS Level 1 | 2025 | CIS Member Server Benchmark v2.1.1, Level 1 |
| CIS Level 2 | 2025 | CIS Member Server Benchmark v2.1.1, cumulative Level 2 |
| STIG | 2019 | Executable SCAP V3R9; manual STIG reference V3R9 |
| STIG | 2022 | Executable SCAP V2R11; manual STIG reference V2R11 |
| STIG | 2025 | Executable SCAP V1R2; manual STIG reference V1R4 |

The executable SCC revisions and exact scanner values are pinned in
[`vars/scc_artifacts.yml`](../vars/scc_artifacts.yml). The 2025 executable
SCAP revision and manual STIG revision are intentionally different; do not
fail the executable assessment for not reporting V1R4, and do not infer manual
qualification from executable coverage.

For this collection qualification, expect CFF certification status to be
`uncertified` unless a separately approved official certification record
exists. CIS always emits `uncertified`; SCC defaults to `uncertified`. Do not
infer certification from a product name or benchmark version.

## 6. Prepare inventories

Create at least two inventories:

1. A supported inventory containing one reachable Member Server for each
   advertised Windows Server version.
2. A negative inventory containing at least one unsupported host and at least
   one unreachable host.

Use the negative inventory to prove that unsupported and unreachable hosts
fail safely and that findings do not leak between inventories. Include a
deliberate failure run so target and execution-node cleanup can be verified on
failure as well as success.

If STIG domain controls are in scope, create a separate domain-controller
inventory and do not mix it into the CIS Member Server inventory. For the
concurrency test, use three separate supported inventories with distinct
inventory aliases, scan IDs, and evidence parents.

## 7. Run the three assessments

Run each profile against the supported inventory:

1. Run the STIG assessment.
2. Run the CIS Level 1 assessment.
3. Run the CIS Level 2 assessment.

For each run, verify:

- The intended playbook, project revision, EE digest, and loaded collection
  revision were used.
- The benchmark version, profile level, and host OS match section 5.
- Assessment remained audit-only.
- Temporary staging was cleaned on success and on the deliberate failure run.
- Findings are associated with the correct host and inventory.
- Manual, not-applicable, unscored, and failed controls remain visible.
- No cross-profile or cross-inventory leakage occurred.
- CFF `certification.status` is the expected `uncertified` value.

Save the job ID, job log, inventory name, host list, EE digest, project SHA,
collection revision and path, benchmark/version metadata, and evidence
location. For CIS, retain the private CFF JSON. For SCC, retain the result XML
and provenance and retain either the accepted CFF/NDJSON receipt or an
independently reproduced CFF JSON produced from that retained XML with the
pinned normalizer.

## 8. Qualify lifecycle, update, and rollback

The profile's AAP lifecycle operation is the job template. Use the supported
`ansible.platform.job_template` resource, or the equivalent AAP UI operation,
to manage its state:

- **Connect:** create or restore the job template with `state: present`.
- **Disconnect:** remove it with `state: absent`.
- **Reconnect:** create it again with the recorded definition and
  `state: present`.

For each profile:

1. Connect the profile and record its identity, AAP profile name, project
   revision, EE digest, historical data, and evidence location.
2. Upgrade the profile content by moving the project to the selected newer
   immutable collection revision and the EE to the matching new image digest.
3. Run a representative assessment and verify the benchmark, profile, scanner,
   and host metadata remain correct.
4. Roll back the project revision and EE digest to the recorded baseline.
5. Run the representative assessment again and verify that profile identity is
   stable, historical data is preserved, and no duplicate resources were
   created.
6. Disconnect the profile by removing its job template with `state: absent`.
7. Attempt to launch the removed template from the AAP job-template Launch
   action or the platform-gateway job-template launch endpoint. The launch
   must fail with a not-found error and must not start a new job.
8. Reconnect the profile by recreating the job template with `state: present`.
   Verify that identity, history, and evidence remain unchanged and that
   another profile is not affected.

Retain the update and rollback job IDs, project revisions, EE digests, loaded
collection revisions, and before/after evidence for the receiving engineer.

## 9. Qualify secure ingestion

For each profile, test ingestion with:

- A valid token
- An invalid token
- A failed POST
- A partial host failure
- A timeout before the endpoint commits
- A lost acknowledgement after the endpoint commits
- Missing output
- A TLS or redirect failure

Use distinct scan IDs for repeated cases.

For a timeout before commit, require the endpoint's authoritative scan state
to remain incomplete. For a lost acknowledgement after commit, do not treat
the client timeout alone as failure. Query the endpoint's recorded scan state
using the same `scan_id` before retrying, and accept the run only if that
authoritative state is complete.

Never accept a partial scan as a successful assessment.

## 10. Qualify concurrency and scale

Run the three profiles concurrently across separate inventories.

Verify that there are no file collisions, mixed findings, missing findings,
cross-inventory leakage, or exposed credentials. Record host count, finding
count, duration, resource use, scan IDs, evidence locations, and all job IDs.

## 11. Capture acceptance evidence

For every acceptance test, retain:

- AAP job ID
- Collection commit SHA
- Loaded collection version and path
- EE image digest
- Inventory name and host list
- Profile and benchmark version
- CFF output or the retained SCC XML plus CFF reproduction evidence
- Cleanup evidence
- Pass or fail result

The receiving engineer must independently reproduce the installation,
assessment, lifecycle, ingestion, concurrency, update, and rollback workflows
before release acceptance.

## 12. Qualify portable exports

Use `playbooks/compliance_export.yml` to exercise the inventory-scoped JSON
and CSV export workflow for CIS Level 1, CIS Level 2, and STIG.

Retain:

- AAP job ID
- Inventory name and host list
- Profile and benchmark version
- Export directory
- JSON and CSV output hashes
- Independent JSON read-back result
- Cross-inventory leakage check result

## 13. Qualify selective remediation

Use `playbooks/compliance_selective_remediation.yml` to exercise exact
selected-rule remediation.

Run this qualification only on a disposable host. Before check mode, capture and
hash the exact original configuration for every selected rule. After the apply,
repeat, verification, and cleanup phases—whether they succeed or fail—restore the
captured original values through the same approved native interface used by the
role. Then independently read the settings back, compare them byte-for-byte with
the before-state evidence, rerun the assessment, and retain the restoration
command output, post-restoration evidence, and final cleanup result.

For each selected rule, retain:

- Before-state evidence
- Check-mode result
- Apply result
- Repeat/idempotence result
- Independent post-remediation verification
- Exact restoration evidence
- Cleanup result

## 14. Inspect retained artifacts

Use `playbooks/inspect_compliance_artifacts.yml` with an existing
`compliance_artifact_dir` to inspect retained execution-node artifacts.

Retain the reported file paths and sizes, and verify that only the expected
owned artifacts remain.
