"""Filter for linking selective compliance remediation evidence."""

from ansible.errors import AnsibleFilterError


DOCUMENTATION = r"""
name: compliance_verification_row
short_description: Link selective compliance remediation evidence for one rule
version_added: "2.2.0"
author:
  - Hen Yaish (@Yaish25491)
description:
  - Links the before, remediation, repeat, and after findings for one rule.
  - Returns the linked statuses, change flags, and verification outcome.
positional: before, remediation, repeat, after, id_field
options:
  _input:
    description: The exact compliance rule ID to link.
    type: string
    required: true
  before:
    description: Findings captured before remediation.
    type: list
    elements: dictionary
    required: true
  remediation:
    description: Findings captured immediately after remediation.
    type: list
    elements: dictionary
    required: true
  repeat:
    description: Findings captured after repeating remediation.
    type: list
    elements: dictionary
    required: true
  after:
    description: Findings captured by the final independent audit.
    type: list
    elements: dictionary
    required: true
  id_field:
    description: The rule ID field in each finding, such as C(stig_id).
    type: string
    required: true
"""

EXAMPLES = r"""
- name: Link selective remediation evidence
  ansible.builtin.debug:
    msg: >-
      {{ 'V-254238' |
         infra.windows_ops.compliance_verification_row(
           before, remediation, repeat, after, 'stig_id') }}
"""

RETURN = r"""
_value:
  description: The linked statuses, change flags, and verification results.
  type: dictionary
  returned: always
"""


def _finding_by_id(findings, rule_id, id_field):
    for finding in findings:
        if str(finding.get(id_field, "")) == str(rule_id):
            return finding
    raise AnsibleFilterError(f"Missing finding for selected rule {rule_id}")


def compliance_verification_row(
    rule_id,
    before,
    remediation,
    repeat,
    after,
    id_field,
):
    """Return one linked before/remediation/repeat/after evidence row."""
    before_finding = _finding_by_id(before, rule_id, id_field)
    remediation_finding = _finding_by_id(remediation, rule_id, id_field)
    repeat_finding = _finding_by_id(repeat, rule_id, id_field)
    after_finding = _finding_by_id(after, rule_id, id_field)

    changed = bool(remediation_finding.get("changed", False))
    repeat_changed = bool(repeat_finding.get("changed", False))
    remediation_status = remediation_finding.get("status")
    repeat_status = repeat_finding.get("status")
    after_status = after_finding.get("status")

    verified = after_status in ["PASS", "NOT_APPLICABLE"]
    manual = after_status == "MANUAL"
    failed = after_status in ["FAIL", "ERROR"] or (not verified and not manual)

    return {
        "rule_id": str(rule_id),
        "before_status": before_finding.get("status"),
        "remediation_status": remediation_status,
        "repeat_status": repeat_status,
        "after_status": after_status,
        "changed": changed,
        "repeat_changed": repeat_changed,
        "idempotent": (
            not repeat_changed and remediation_status == repeat_status
        ),
        "verified": verified,
        "manual": manual,
        "failed": failed,
    }


class FilterModule:
    """Selective compliance remediation filters."""

    def filters(self):
        return {
            "compliance_verification_row": compliance_verification_row,
        }
