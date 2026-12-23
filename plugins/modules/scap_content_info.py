# GNU General Public License v3.0+


DOCUMENTATION = r"""
---
module: scap_content_info
short_description: >-
  Validate pinned SCAP benchmark content and assessment identities
description:
  - Reads a SCAP XML document or a ZIP containing exactly one XML document.
  - Validates benchmark identity and version before content is used by SCC.
  - Optionally validates a complete result, its requested profile and
    target identity.
  - Does not extract files, run scans, normalize findings or change
    configuration.
version_added: '2.2.0'
author:
  - Hen Yaish (@Yaish25491)
options:
  path:
    description: >-
      Local XML or ZIP path on the controller or execution environment.
    type: path
    required: true
  benchmark_id:
    description: >-
      Exact expected XCCDF benchmark ID from the pinned content manifest.
    type: str
    required: true
  benchmark_version:
    description: Exact expected XCCDF version, for example V(002.011).
    type: str
    required: true
  profile_id:
    description: >-
      Expected full XCCDF profile ID. Empty disables profile validation.
    type: str
    default: ''
  results:
    description: >-
      Require one complete TestResult instead of source benchmark content.
    type: bool
    default: false
  expected_rules:
    description:
      - Exact source rule IDs required in a result.
      - If omitted, all rule definitions in the document are required.
    type: list
    elements: str
  expected_targets:
    description:
      - Accepted native hostnames or FQDNs for the assessed host.
      - Comparison ignores case and a trailing DNS dot.
    type: list
    elements: str
    default: []
attributes:
  check_mode:
    description: Reads and validates the same input without making changes.
    support: full
  diff_mode:
    description: This read-only information module does not produce diffs.
    support: none
"""

EXAMPLES = r"""
- name: Validate source before deploying it
  infra.windows_ops.scap_content_info:
    path: /srv/scap/windows-2022.zip
    benchmark_id: xccdf_mil.disa.stig_benchmark_MS_Windows_Server_2022_STIG
    benchmark_version: '002.011'
    profile_id: xccdf_mil.disa.stig_profile_MAC-1_Classified

- name: Validate an assessment before normalization
  infra.windows_ops.scap_content_info:
    path: /srv/results/host.xml
    benchmark_id: xccdf_mil.disa.stig_benchmark_MS_Windows_Server_2022_STIG
    benchmark_version: '002.011'
    profile_id: xccdf_mil.disa.stig_profile_MAC-1_Classified
    results: true
    expected_targets: [server.example.test, server]
"""

RETURN = r"""
benchmark_id:
  description: Verified XCCDF benchmark ID.
  returned: success
  type: str
benchmark_version:
  description: Verified XCCDF version.
  returned: success
  type: str
title:
  description: Source benchmark title.
  returned: success
  type: str
rule_ids:
  description: Sorted source rule IDs.
  returned: success
  type: list
  elements: str
rule_count:
  description: Number of distinct source rule definitions.
  returned: success
  type: int
profile_ids:
  description: Declared source profile IDs.
  returned: success
  type: list
  elements: str
result_count:
  description: Number of verified result rows, or zero for source content.
  returned: success
  type: int
target:
  description: Verified result target, or empty for source content.
  returned: success
  type: str
statuses:
  description: Count by unchanged XCCDF status, or empty for source content.
  returned: success
  type: dict
"""


# Ansible requires documentation blocks before module imports.
from xml.etree.ElementTree import ParseError  # noqa: E402
from zipfile import BadZipFile  # noqa: E402

from ansible.module_utils.basic import AnsibleModule  # noqa: E402
from ansible_collections.infra.windows_ops.plugins.module_utils.scap import (  # noqa: E402,E501
    inspect_scap,
)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            path=dict(type="path", required=True),
            benchmark_id=dict(type="str", required=True),
            benchmark_version=dict(type="str", required=True),
            profile_id=dict(type="str", default=""),
            results=dict(type="bool", default=False),
            expected_rules=dict(type="list", elements="str"),
            expected_targets=dict(type="list", elements="str", default=[]),
        ),
        supports_check_mode=True,
    )
    try:
        result = inspect_scap(**module.params)
    except (OSError, ValueError, ParseError, BadZipFile, RuntimeError) as exc:
        module.fail_json(msg=f"SCAP validation failed: {exc}")
    module.exit_json(changed=False, **result)


if __name__ == "__main__":
    main()
