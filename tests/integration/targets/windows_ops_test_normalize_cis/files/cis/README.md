# Native Windows CIS report fixtures

These are production `windows_manage_cis` assessment results captured on
20 December 2026 from standalone Windows Server 2019, 2022 and 2025 VMs.
Inventory aliases were set to `fixture_ws<year>` before execution; no addresses
or credentials are included. `report_prepare.yml` built each report from actual
native reader results. The role ran with `audit_only: true`, disruptive approval
disabled and report generation disabled; only controller artifact copies changed.

Each L1 receipt selects `1.1.1` and `1.2.3`. Each L2 receipt additionally selects
L2-only `2.3.7.1`. These are deliberately partial profile fixtures, not complete
CIS assessments. `AUDITED` configuration observations, including configuration
PASS, and `MANUAL` findings are all unscored on these standalone fixtures.
Domain policy, full remediation and AAP ingestion are not qualified here.

The JSON files retain their production evidence and exact source identities.
The 2025 L2 receipt requires the separately reviewed report-evidence correction
that supplies registry-policy identity and expected values. The capture manifest
records source revisions/file hashes and receipt hashes. Preparation enforces
each receipt hash; source hashes describe capture context rather than silently
regenerating expected observations when implementation files change.

`windows_ops_test_normalize_cis/files/prepare.py` builds test metadata from the
existing shipped catalogs and **independently authored test-only instructions**.
This avoids copying the full licensed benchmark instructions into fixtures.
Those generated instructions exercise field preservation, not official prose
correctness. Real normalization uses the operator's matching, reviewed source
metadata with full Description, Audit and Remediation sections. Source correctness
and profile membership also have their existing separate catalog tests.
