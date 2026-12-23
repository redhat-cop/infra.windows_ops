# GNU General Public License v3.0+

from __future__ import absolute_import, division, print_function

__metaclass__ = type


DOCUMENTATION = r"""
---
module: normalize_xccdf
short_description: Normalize XCCDF results to common compliance findings format
description:
  - Parses XCCDF result XML files produced by DISA SCC, OpenSCAP, or any
    SCAP 1.2/1.3 compliant scanner.
  - Produces the Common Findings Format (CFF) 1.0.0 envelope.
  - Keeps notchecked and informational results as C(not_checked), never PASS.
  - Omits only notselected rows that are outside the selected profile.
  - Uses current DISA V identifiers for Windows remediation routing.
  - Validates every input before writing any output; missing, malformed,
    empty or ambiguous results fail instead of finalizing a partial scan.
  - Writes reports and token-bearing bodies atomically with mode 0600.
  - Repeated identical inputs and private outputs are unchanged.
  - Aggregates results across multiple hosts.
  - Output is the scanner-agnostic format consumed by the compliance API.
  - Shared logic lives in module_utils/normalize_common.py.
  - Missing reviewed impact metadata is reported as unknown.
  - Scanner completion time supplies the timestamp, with file modification
    time as a stable fallback. All times are normalized to UTC.
requirements:
  - PyYAML (only when rules_metadata_file is supplied)
version_added: "2.2.0"
options:
  results_files:
    description: List of XCCDF result XML file paths to process
    type: list
    elements: path
    required: true
  output_file:
    description: Path to write the private normalized JSON output.
    type: path
    required: true
  profile_name:
    description: Human-readable profile name for the output report.
    type: str
    required: false
    version_added: "2.2.0"
  profile_id:
    description: Compliance profile ID; defaults to the source benchmark ID.
    type: str
    default: ''
  scanner_version:
    description: Scanner software version for scan metadata.
    type: str
    default: ''
  scanner_tier:
    description: Scanner tier (1 shipped, 2 BYOS, 3 hybrid).
    type: int
    default: 2
    choices: [1, 2, 3]
  framework:
    description: Compliance framework hint (auto, DISA_STIG, CIS).
    type: str
    required: false
    default: auto
    choices: [auto, DISA_STIG, CIS]
    version_added: "2.2.0"
  certification_status:
    description: >-
      Scanner certification level (certified, conformant, uncertified).
    type: str
    required: false
    default: uncertified
    choices: [certified, conformant, uncertified]
    version_added: "2.2.0"
  certification_authority:
    description: Certifying body (e.g. "NIST SCAP 1.2", "CIS").
    type: str
    required: false
    default: ""
    version_added: "2.2.0"
  rules_metadata_file:
    description:
      - Optional YAML file containing a rules list, keyed by id and stig_id.
      - Can provide reviewed aap_impact, aap_impact_reason and fix_text
        strings.
      - Explicit missing or malformed metadata fails the operation.
    type: path
    required: false
    default: ""
    version_added: "2.2.0"
  scanner_name:
    description:
      - Scanner identifier, for example V(openscap) or V(scc).
      - CFF metadata uses V(custom) for names outside its scanner enum and
        retains the supplied name in the product field and each finding.
    type: str
    required: false
    default: openscap
    version_added: "2.2.0"
  target_host:
    description:
      - Explicit inventory hostname for one independently validated result
        file.
      - Preserves host association when collision-safe local filenames are
        used.
      - Must not be used to associate multiple result files with one host.
    type: str
    default: ''
    version_added: '2.2.0'
  compose_post_body:
    description: Compose a private POST body; requires O(scan_id).
    type: bool
    required: false
    default: false
    version_added: "2.2.0"
  finalize:
    description: >-
      Set the finalize field in the POST body after all inputs validate.
    type: bool
    required: false
    default: false
    version_added: "2.2.0"
  ingest_token:
    description:
      - Bearer token for the compliance ingest API.
      - This value is treated as sensitive and will not be logged.
    type: str
    required: false
    default: ""
    version_added: "2.2.0"
  post_body_format:
    description: Format for the POST body (json or ndjson).
    type: str
    required: false
    default: ndjson
    choices: [json, ndjson]
    version_added: "2.2.0"
  scan_id:
    description: Unique scan identifier to embed in normalized output.
    type: str
    required: false
    default: ""
    version_added: "2.2.0"
attributes:
  check_mode:
    description: >-
      Validates inputs and predicts output changes without writing files.
    support: full
  diff_mode:
    description: >-
      Does not expose sensitive findings or token-bearing bodies in diffs.
    support: none
author:
  - Hen Yaish (@Yaish25491)
"""

EXAMPLES = r"""
- name: Normalize SCC XCCDF results
  infra.windows_ops.normalize_xccdf:
    results_files:
      - /tmp/scan-results/xccdf-results-webserver01.xml
    output_file: /tmp/compliance-report.json
    scanner_name: scc
    framework: DISA_STIG
    scanner_version: "5.16"
    certification_status: uncertified
  register: normalized

- name: Normalize OpenSCAP XCCDF results (default scanner_name)
  infra.windows_ops.normalize_xccdf:
    results_files:
      - /tmp/scan-results/xccdf-results-webserver01.xml
    output_file: /tmp/compliance-report.json
  register: normalized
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


# Ansible requires documentation blocks before module imports.
from ansible.module_utils.basic import AnsibleModule  # noqa: E402
from ansible_collections.infra.windows_ops.plugins.module_utils import (  # noqa: E402,E501
    normalize_common,
)


def main():
    module = AnsibleModule(
        argument_spec=normalize_common.ARGUMENT_SPEC,
        supports_check_mode=True,
    )
    normalize_common.run_normalize(module)


if __name__ == "__main__":
    main()
