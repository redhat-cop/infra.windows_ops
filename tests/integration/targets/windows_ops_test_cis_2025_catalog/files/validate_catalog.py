"""Verify the 2025 catalog against the independently pinned PDF index."""

import gzip
import hashlib
import json
from pathlib import Path
import sys

import yaml

repo = Path(sys.argv[1]).resolve()
data = yaml.safe_load((repo / 'roles/windows_manage_cis/vars'
                       / 'cis_2025_v2_1_1.yml').read_text())
source = json.loads(gzip.decompress(
    (Path(__file__).parent / 'source-index.json.gz').read_bytes()
))
metadata = data['windows_manage_cis__benchmark']
actual = data['windows_manage_cis__catalog']
assert len(actual) == len({r['rule_id'] for r in actual}) == 428
assert metadata['version'] == '2.1.1'
assert metadata['pdf_sha256'] == source['pdf_sha256']
index = {r['rule_id']: r for r in source['rules']}
assert {r['rule_id'] for r in actual} == set(index)
for control in actual:
    proof = index[control['rule_id']]
    assert hashlib.sha256(control['title'].encode()).hexdigest() == (
        proof['title_sha256']
    ), control['rule_id']
    for field in ['profiles', 'assessment']:
        assert control[field] == proof[field], control['rule_id']
    assert control['source_pdf_page'] == proof['pdf_page']
    assert control['benchmark_mapping_verified']
    assert control['kind'] in ['manual', 'account_policy', 'audit_policy',
                               'registry']
    if control['kind'] == 'account_policy':
        reviewed = source['reviewed_account_settings'][control['rule_id']]
        assert control['key'] == reviewed['key']
        assert control['comparator'] == reviewed['comparator']
        assert control['source_bound'] == reviewed['bound']
        assert control['assessment'] == 'Automated'
    elif control['kind'] == 'audit_policy':
        reviewed = source['reviewed_audit_settings'][control['rule_id']]
        for field in ['subcategory', 'subcategory_guid', 'comparator',
                      'required_flags']:
            assert control[field] == reviewed[field], control['rule_id']
        assert control['assessment'] == 'Automated'
        assert 'Level 1 - Member Server' in control['profiles']
    elif control['kind'] == 'registry':
        reviewed = source['reviewed_registry_settings'][control['rule_id']]
        for field in ['path', 'name', 'registry_type', 'expected_type',
                      'value']:
            assert control[field] == reviewed[field], control['rule_id']
        assert control['assessment'] == 'Automated'
    else:
        assert control['manual_reason']
        if control['assessment'] == 'Automated':
            assert 'implementation is pending' in control['manual_reason']
for label, expected in source['member_profiles'].items():
    profiles = {label}
    if label == 'Level 2 - Member Server':
        profiles.add('Level 1 - Member Server')
    selected = {r['rule_id'] for r in actual if set(r['profiles']) & profiles}
    assert selected == set(expected), label
assert len(source['member_profiles']['Level 1 - Member Server']) == 312
assert len(source['member_profiles']['Level 2 - Member Server']) == 390
controls = {r['rule_id']: r for r in actual}
assert controls['1.2.3']['kind'] == 'manual'
assert controls['1.2.3']['assessment'] == 'Manual'
assert 'Administrator account lockout' in controls['1.2.3']['title']
assert controls['1.2.4']['key'] == 'ResetLockoutCount'
assert sum(r['kind'] == 'account_policy' for r in actual) == 9
assert sum(r['kind'] == 'audit_policy' for r in actual) == 27
assert controls['17.8.1']['comparator'] == 'equal'
assert controls['17.8.1']['required_flags'] == ['success']
assert controls['17.2.5']['comparator'] == 'includes'
assert controls['17.2.5']['required_flags'] == ['success']
assert controls['17.3.1']['subcategory'] == 'Plug and Play Events'
assert controls['17.7.4']['subcategory_guid'] == (
    '{0cce9232-69ae-11d9-bed3-505054503030}'
)
print(json.dumps({'source_rules': 428, 'l1_member': 312, 'l2_member': 390,
                  'implemented_account_controls': 9,
                  'implemented_audit_controls': 27}))

assert controls['1.1.6']['kind'] == 'registry'
assert controls['1.1.6']['name'] == 'RelaxMinimumPasswordLengthLimits'
assert controls['1.1.7']['key'] == 'ClearTextPassword'
assert sum(r['kind'] == 'registry' for r in actual) == 1
