# Native DISA SCC assessment

`infra.windows_ops.run_scc` assesses Windows Server without invoking the
STIG remediation role. It prepares verified SCC artifacts on the controller,
assesses each target with native executable content, validates each result and
normalizes it through the reused CFF helper. All three plays run in one job. The controller/EE requires `unzip` (including
`zipinfo`) for the built-in archive extraction tasks. For AAP qualification, see the
[AAP qualification runbook](README_AAP.md).

```bash
ansible-playbook infra.windows_ops.run_scc -i inventory.yml \
  -e compliance_target_hosts=windows \
  -e scc_evidence_dir=/srv/compliance/evidence
```

`--limit` is rejected before acquisition or host assessment because it can
skip the localhost coordinator. Select targets with `compliance_target_hosts`
instead.

The optional evidence parent must already exist and have appropriate private
permissions. The job creates unique owned controller and target directories,
removes staging on success/failure and independently verifies cleanup. It
preserves caller-owned parents and staged input files. Transport loss can
prevent target cleanup; that outcome fails the job and requires recovery of
the reported owned path after connectivity returns.

## Content and coverage

The authoritative URLs, versions and SHA256 values are in
[`vars/scc_artifacts.yml`](../vars/scc_artifacts.yml). SCC binaries are acquired
at runtime under ADR-038 and are not included in the collection or an EE.

| Windows Server | Native build | Executable SCAP | Source rules | Manual STIG reference |
| --- | --- | --- | --- | --- |
| 2019 | 17763 | V3R9 | 220 | V3R9, 282 rules |
| 2022 | 20348 | V2R11 | 216 | V2R11, 277 rules |
| 2025 | 26100 | V1R2 | 226 | V1R4, 291 rules |

These are source definition counts, not passing findings or complete manual
STIG coverage. Applicability depends on the native profile and host role. The
2025 executable SCAP revision differs from the manual STIG revision. Manual
requirements and source revisions outside executable SCAP remain separate
coverage work. Existing per-OS remediation roles are unchanged.

The job validates exact benchmark/version/profile/host identity and complete
source rule membership. It rejects unsupported builds, cross-version fallback,
CPE bypass, unverified staging and missing/ambiguous/partial output. A scanner
exit code alone is insufficient. Assessment findings can include FAIL and N/A
while the assessment job itself completes successfully.

## Inputs

| Variable | Meaning |
| --- | --- |
| `compliance_target_hosts` | Nonempty inventory selection; defaults to all non-localhost hosts. |
| `scc_mac_level` | Source-declared profile suffix; default `MAC-1_Classified`. |
| `scc_offline` | Require staged scanner and native benchmark inputs; no downloads. |
| `scc_bundle_path` | Exact pre-staged outer SCC bundle. Explicit missing/corrupt files fail. |
| `scc_cache_dir` | Read-only staging parent; default `/tmp/compliance-scc`. Existing files are always verified. |
| `scap_content_ee_dir` | Exact benchmark ZIP staging directory; default `/usr/share/scap/windows`. |
| `scc_share_path` | Optional target-accessible parent containing the pinned portable `scc-5.16_Windows.zip`; unpacked trees are not executed. |
| `fetch_dest_dir` | Optional existing private controller parent for unique staging. |
| `target_scc_dir`, `target_results_dir` | Optional existing private target parents; parents are preserved. |
| `scc_scan_timeout` | Native scan timeout, default 1200 seconds. |
| `scc_evidence_dir` | Optional private existing parent for retained result XML and provenance. |
| `scc_rules_metadata_files` | Optional OS-year to version-matched rule metadata mapping. |
| `backstage_api_url`, `scan_id`, `ingest_token` | Optional HTTPS ingestion endpoint and per-scan authorization. |

For offline execution, provide `scc_offline=true`, the pinned outer bundle and
the three benchmark filenames from the manifest. Corrupt files never trigger
an unverified fallback. Optional API ingestion retains the existing CFF/NDJSON
interface. Partial inventories cannot finalize ingestion. Certification defaults
to `uncertified`; no exact-version certification is inferred from a product name.

`--check` validates native identity on every selected host without downloading,
extracting or running SCC, creating scanner staging or posting findings.
Unreachable and unsupported hosts fail check mode as well as normal execution.

## Normalization contract

The report conforms to CFF 1.0.0: `version`, `scan_metadata`, `findings` and
`summary`, including `summary.total`. CFF severity remains `high`, `medium`
or `low`. SCC is represented as scanner name `custom` with product `scc`,
following the CFF scanner enum. The ingestion preamble retains `scanner: scc`.
Current DISA V identifiers route Windows remediation; original scanner rule
IDs remain in `evidence.scanner_rule_id`. Legacy SV cross-references never
replace current V IDs. Full source instructions are preserved.

Only `notselected` rows are omitted. `notchecked` and `informational` become
`not_checked`; `unknown` becomes `error`; `fixed` becomes `pass`. The conservative
informational mapping follows NIST XCCDF semantics (an observation is not
proof of compliance) and intentionally differs from the developer guide's
informational-to-pass example. Raw statuses remain in `evidence.actual_value`.
Rules without reviewed impact metadata report `aap_impact: unknown`.

The public normalizer validates **all** input files before writing a report
or token-bearing POST body. Invalid, missing, duplicate or empty results fail;
no partial input can produce a finalize request. Outputs use atomic mode-0600
replacement; symlink outputs and overwriting source receipts are rejected.
Identical inputs and existing private outputs produce `changed: false`.
Check mode predicts changes without creating directories, changing permissions
or writing files. The optional POST body belongs to the caller and must be
removed after ingestion; the assessment playbook cleans its owned workspace.

The pinned CFF schema used by tests comes from the
[profile developer guide](https://gitlab.cee.redhat.com/mferrari/aap-compliance-pipelines/-/blob/dbfbeaf487f4a0ff815365d8e1c4b698d6be6766/docs/compliance-profile-developer-guide.md).
XCCDF outcome semantics are defined by
[NIST IR 7275 Revision 4](https://csrc.nist.gov/pubs/ir/7275/r4/upd1/final).
Every selected rule must appear exactly once in the generated reports; missing or
duplicate selected rules fail before report generation.

## Validation status

The current AAP 2.7 qualification covers the supported Windows Server Member
Server matrix and profile-specific execution environments. Domain-controller
coverage, additional transports, and future OCSF integration remain separate
work-plan items. This change retains the current CFF interface and does not
claim formal scanner certification.
