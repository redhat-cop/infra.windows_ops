# GNU General Public License v3.0+

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: normalize_cis
short_description: Normalize source-bound Windows CIS reports to CFF
description:
- Parses JSON reports from C(infra.windows_ops.windows_manage_cis)
  for Windows Server 2019, 2022 and 2025.
- Normalizes Level 1 and cumulative Level 2 Member Server profiles
  to CFF 1.0.0 JSON and optional JSON or NDJSON ingestion bodies.
- Requires source metadata with an exact benchmark name, version,
  PDF SHA256 and Windows target build match. Validates rule titles,
  profile membership, unique host/rule identities, scored control
  scope and reported coverage counts.
- Preserves AUDITED and MANUAL outcomes as not_checked, including
  configuration observations. Only scored PASS/FAIL role outcomes
  become pass/fail findings.
- Retains benchmark version, scan level, recommendation level, scored
  state and actual/expected evidence for every finding.
- Uses source Description, Audit and Remediation sections without
  truncating instructions. CIS does not assign severity ratings; severity
  defaults to medium with this origin identified. Unreviewed AAP impact
  remains unknown.
- Reads host reports individually in module Python rather than expanding
  findings in Jinja2. Limits each JSON input to 32 MiB.
- All inputs validate before output publication. Rejects empty, malformed,
  duplicate-key, identity-mismatched and inconsistent reports. Selected
  subsets are permitted and retain their incomplete-profile coverage.
- Aggregates distinct hosts at the same CIS level; does not mix L1/L2
  identities in one scan. Each host retains its own benchmark metadata
  in scan_metadata.source_reports.
- Uses role execution_start, including its required timezone, for
  a stable UTC timestamp. It is an assessment start time, not a fabricated
  completion time.
- Writes private atomic files with mode 0600. Repeated identical inputs
  and private outputs are unchanged. Check mode parses all inputs
  without writing files.
- Composes ingestion bodies without performing HTTP requests. Certification
  is always uncertified; this adapter does not establish CIS certification.
version_added: 2.2.0
options:
  results_files:
    description: Paths to modern windows_manage_cis JSON reports,
      one distinct host per file.
    type: list
    elements: path
    required: true
  output_file:
    description: Path to write the private normalized JSON output.
    type: path
    required: true
  profile_name:
    description: Human-readable registration name; defaults to the
      source Member Server profile.
    type: str
    required: false
    version_added: 2.2.0
  profile_id:
    description:
      - Profile registration ID; defaults to the source identity.
      - Mixed OS versions use a shared level identity.
    type: str
    default: ''
  scanner_version:
    description: Scanner software version for scan metadata.
    type: str
    default: ''
  scanner_tier:
    description: Scanner tier (1 shipped, 2 BYOS, 3 hybrid).
    type: int
    default: 1
    choices:
    - 1
    - 2
    - 3
  target_host:
    description:
    - Expected inventory hostname for exactly one report.
    - Must match the native report identity; never relabels an assessment.
    type: str
    default: ''
    version_added: 2.2.0
  compose_post_body:
    description: Compose a private POST body; requires O(scan_id).
    type: bool
    required: false
    default: false
    version_added: 2.2.0
  finalize:
    description: Set the finalize field in the POST body after all
      inputs validate.
    type: bool
    required: false
    default: false
    version_added: 2.2.0
  ingest_token:
    description:
    - Bearer token for the compliance ingest API.
    - This value is treated as sensitive and will not be logged.
    type: str
    required: false
    default: ''
    version_added: 2.2.0
  post_body_format:
    description: Format for the POST body (json or ndjson).
    type: str
    required: false
    default: ndjson
    choices:
    - json
    - ndjson
    version_added: 2.2.0
  scan_id:
    description: Unique scan identifier to embed in normalized output.
    type: str
    required: false
    default: ''
    version_added: 2.2.0
  rules_metadata_files:
    description:
    - Paths to source recommendation JSON or YAML files, one per benchmark
      version. Required on the host executing this module.
    - Each file contains benchmark, version, pdf_sha256, source_recommendations
      and rules. Every rule requires rule_id, title, assessment, profiles,
      and sections with nonempty Description, Audit and Remediation
      strings.
    - The retained recommendations.json extractions use this format.
      Provision the appropriate licensed metadata to the execution
      environment; the local docs directory is not packaged.
    - Rule profiles may contain other publisher labels. Only the exact
      Level 1 - Member Server and Level 2 - Member Server labels make a
      recommendation eligible. L2 inherits L1; DC-only and Next
      Generation rows are excluded from Member Server coverage.
    - Inputs with duplicate benchmark identities, missing instructions
      or invalid recommendation IDs fail before publication.
    - YAML metadata rejects duplicate keys and aliases. Host result
      files must always be JSON.
    type: list
    elements: path
    required: true
  cis_level:
    description: Optional expected scan level. When omitted, infer
      from the exact source profile.
    type: int
    choices:
    - 1
    - 2
attributes:
  check_mode:
    description: Validates inputs and predicts output changes without
      writing files.
    support: full
  diff_mode:
    description: Does not expose sensitive findings or token-bearing
      bodies in diffs.
    support: none
author:
- Hen Yaish (@Yaish25491)
notes:
- Run this module where the fetched result and source metadata files
  reside, normally the controller. No Windows or network dependency
  is needed for normalization.
- Validation proves internal source/report consistency, not host trust,
  effective domain policy, complete automation, or product certification.
- Finding evidence values are CFF strings; structured role observations
  are preserved as JSON strings. The source status and assessment
  limits remain visible.
- Accepts the exact numeric count strings emitted by core 2.18 and
  validates them before converting required coverage counts to integers.
requirements:
- PyYAML (only for .yml/.yaml rules metadata)
"""

EXAMPLES = r"""
- name: Normalize a Windows CIS Level 1 assessment on the controller
  infra.windows_ops.normalize_cis:
    results_files:
      - /runner/artifacts/windows01_cis_compliance.json
    rules_metadata_files:
      - /runner/project/rules/cis_windows_2022.json
    output_file: /runner/artifacts/cis-l1-cff.json
    cis_level: 1
    target_host: windows01

- name: Compose a private L2 ingestion body without sending it
  infra.windows_ops.normalize_cis:
    results_files:
      - /runner/artifacts/windows01_cis_compliance.json
    rules_metadata_files:
      - /runner/project/rules/cis_windows_2022.json
    output_file: /runner/artifacts/cis-l2-cff.json
    cis_level: 2
    compose_post_body: true
    post_body_format: ndjson
    scan_id: "{{ compliance_scan_id }}"
    ingest_token: "{{ compliance_ingest_token }}"
    finalize: true
  no_log: true
"""

RETURN = r"""
hosts_processed:
  description: Number of hosts whose results were normalized
  returned: always
  type: int
total_findings:
  description: Total number of individual findings across all hosts
  returned: always
  type: int
summary:
  description: Total and counts for all five CFF assessment statuses.
  returned: always
  type: dict
  contains:
    total:
      description: Total number of normalized findings.
      returned: always
      type: int
    pass:
      description: Number of findings with a pass status.
      returned: always
      type: int
    fail:
      description: Number of findings with a fail status.
      returned: always
      type: int
    error:
      description: Number of findings with an error status.
      returned: always
      type: int
    not_applicable:
      description: Number of findings that are not applicable.
      returned: always
      type: int
    not_checked:
      description: Number of findings that were not checked.
      returned: always
      type: int
output_file:
  description: Path to the written output file
  returned: always
  type: str
post_file:
  description: >-
    Path to the private POST body, including its predicted check-mode path.
  returned: When compose_post_body is true.
  type: str
"""

from ansible.module_utils.basic import AnsibleModule  # noqa: E402
from ansible_collections.infra.windows_ops.plugins.module_utils import (  # noqa: E402,E501
    cis_normalize,
)


def main():
    module = AnsibleModule(
        argument_spec=cis_normalize.ARGUMENT_SPEC,
        supports_check_mode=True,
    )
    cis_normalize.run_normalize(module)


if __name__ == "__main__":
    main()
