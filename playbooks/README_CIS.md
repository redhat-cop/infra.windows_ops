# Windows CIS assessment pipeline

`run_cis.yml` runs one assessment job: execution-node preparation,
native Windows reads, then per-host CFF normalization and optional ingestion.
It uses `windows_manage_cis` and `normalize_cis`. Select L1 or cumulative L2
with `cis_level`; each OS keeps its own benchmark/version/source hash. For
AAP qualification, see the [AAP qualification runbook](README_AAP.md).

Supported Member Server builds are 17763 (2019), 20348 (2022) and 26100 (2025).
Standalone hosts retain configuration observations as unscored findings. Domain
controllers and workstation builds require different publisher profiles and are
rejected. Use a filename-safe inventory alias of at most 235 ASCII letters,
digits, dots, underscores or hyphens; transport addresses belong in
`ansible_host`.

## Run from the collection checkout

Provide the matching reviewed JSON/YAML recommendation metadata on the execution
node. `ansible-doc infra.windows_ops.normalize_cis` describes its format. The
metadata must match the active role benchmark name, version and PDF SHA256 and
contain meaningful Description, Audit and Remediation sections. Reviewed source
metadata is packaged at `files/cis_metadata/` for AAP project checkouts; local
`docs/` remains excluded from collection distributions.

For example, save these non-secret inputs in `cis-inputs.yml`:

```yaml
cis_level: 1
cis_rules_metadata_files:
  '2019': /runner/project/rules/cis_windows_2019.yml
  '2022': /runner/project/rules/cis_windows_2022.yml
  '2025': /runner/project/rules/cis_windows_2025.yml
cis_evidence_dir: /runner/artifacts/cis-evidence
```

Supply only the OS metadata needed by the selected inventory. Create the private
evidence parent first, then run:

```bash
ansible-playbook playbooks/run_cis.yml \
  -i tests/integration/inventory.winrm -e @cis-inputs.yml
```

Use `compliance_target_hosts` for an inventory group/pattern. The complete
assessment workflow does not support `--limit`, tag filtering or role overrides that
would enable remediation, suppress reports or select individual rules. The
result must contain the complete selected Member Server profile. Selective
remediation and linked verification are separate workflows.

The role runs with audit-only and task-level check mode enabled. Native readers
supply observed values. Report files are the intended target writes and live
only inside a unique owned directory. The job verifies fetched SHA256 bytes,
removes the target directory and verifies its absence before publishing host
completion. Filenames on the execution node use a hash of the inventory alias.

Command-line `--check` performs configuration/source-file and native-identity
preflight with no new assessment reports, staging directories or POSTs. Use the
normalizer module directly in check mode to parse already existing receipts.

## Evidence and ingestion

Configure an existing `cis_evidence_dir`, an API endpoint, or both. Every retained
run gets its own private child directory. Raw reports, CFF JSON and provenance
use private files; authorization bodies are never retained there.

For ingestion, supply `backstage_api_url`, `scan_id` and `ingest_token` through an
approved credentials/Vault path. The endpoint must use HTTPS with certificate
verification. `compliance_ca_path` can supply the trusted CA file. Authorization
is kept out of normal logs and POST bodies have mode 0600 in private staging.
`compliance_ingest_timeout` controls each HTTP socket timeout in seconds (1–300,
default 120). A missing acknowledgement can leave the remote result uncertain;
inspect the scan state before retrying.

The pipeline validates every available report before the first POST, streams
one host's NDJSON from disk at a time and stops at the first failed POST. Only
the last body can finalize, and only when every selected host completed. Failed
HTTP/transport confirmation fails the job; verify API state before retrying an
ambiguous response. Live AAP/API compatibility is exercised by the AAP
qualification runbook; a successful run does not certify benchmark compliance.
Every selected rule must appear exactly once in the generated reports; missing
or duplicate selected rules fail before report generation.

Unreachable, unsupported, incomplete and corrupt host results cannot finalize a
partial assessment. Owned local staging cleanup is attempted and independently
verified on success and failure. Cleanup failure fails the job. If a target is
offline during remote cleanup, bring that same fixture back and inspect the
reported owned directory before removing it; never remove the caller's parent.

A successfully executed assessment can contain failed, manual and unscored
findings. Its result describes observed coverage and does not certify CIS
compliance. Benchmark implementation/qualification and domain-policy evidence
retain their separate per-rule obligations.
