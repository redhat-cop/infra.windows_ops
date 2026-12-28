"""Verify the 2019 catalog against the independently pinned PDF index."""

import gzip
import hashlib
import json
from pathlib import Path
import sys

import yaml

repo = Path(sys.argv[1]).resolve()
data = yaml.safe_load((repo / 'roles/windows_manage_cis/vars'
                       / 'cis_2019_v5_0_1.yml').read_text())
source = json.loads(gzip.decompress(
    (Path(__file__).parent / 'source-index.json.gz').read_bytes()
))
metadata = data['windows_manage_cis__benchmark']
actual = data['windows_manage_cis__catalog']
assert len(actual) == len({r['rule_id'] for r in actual}) == 400
assert metadata['version'] == '5.0.1'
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
                               'registry_policy']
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
    elif control['kind'] == 'registry_policy':
        assert control['settings'] == source['reviewed_registry_settings'][
            control['rule_id']]
        assert control['settings']
        for setting in control['settings']:
            assert setting['path'].startswith('HKLM:' + chr(92))
            assert setting['name'] and ' ' not in setting['name']
            assert setting['registry_type'] in ['dword', 'string']
            assert setting['comparator'] in [
                'equal', 'allowed', 'minimum', 'maximum', 'range',
                'hardened_unc']
        assert control['requires_disruption_approval']
        assert control['assessment'] == 'Automated'
    else:
        assert control['manual_reason']
        assert control['manual_procedure'] and control['manual_evidence']
    assert control['documentation'].startswith(
        'roles/windows_manage_cis/docs/'
        'windows-server-2019/coverage.md#control-')
    document, anchor = control['documentation'].split('#')
    assert ('id="' + anchor + '"') in (repo / document).read_text()
for label, expected in source['member_profiles'].items():
    profiles = {label}
    if label == 'Level 2 - Member Server':
        profiles.add('Level 1 - Member Server')
    selected = {r['rule_id'] for r in actual if set(r['profiles']) & profiles}
    assert selected == set(expected), label
assert len(source['member_profiles']['Level 1 - Member Server']) == 297
assert len(source['member_profiles']['Level 2 - Member Server']) == 366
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
print(json.dumps({'source_rules': 400, 'l1_member': 297, 'l2_member': 366,
                  'implemented_account_controls': 9,
                  'implemented_audit_controls': 27}))

assert metadata['os_version'] == '2019' and metadata['os_build'] == '17763'
assert metadata['implemented_registry_rules'] == 255
assert len(source['reviewed_registry_settings']) == 255
assert metadata['documentation_recommendations'] == 400
assert sum(r['kind'] == 'registry_policy' for r in actual) == 255
# Independent regression anchors for PDF wrapping and nontrivial bounds.
assert controls['2.3.4.1']['settings'][0]['path'].endswith(
    r'LanMan Print Services\Servers')
assert controls['18.7.1']['settings'][0]['path'].endswith(
    r'Windows NT\Printers')
assert controls['18.10.57.3.9.5']['settings'][0]['path'].endswith(
    r'Windows NT\Terminal Services')
assert controls['2.3.7.3']['settings'][0]['minimum'] == 1
assert controls['2.3.17.2']['settings'][0]['allowed'] == [1, 2]
assert controls['18.10.26.2.2']['settings'][0]['comparator'] == 'minimum'
assert controls['18.10.26.2.2']['settings'][0]['value'] == 196608
assert controls['18.4.4']['settings'][1]['path'].startswith(
    r'HKLM:\SOFTWARE\Wow6432Node')
assert len(controls['18.6.9.1']['settings']) == 4
assert len(controls['18.6.20.1']['settings']) == 5
for control in actual:
    if control['kind'] == 'registry_policy':
        assert set(control['profiles']) & {
            'Level 1 - Member Server', 'Level 2 - Member Server'}
print(json.dumps({'registry_controls': 255, 'documented_source_ids': 400}))

assert controls['18.4.4']['settings'][0]['accepted_registry_types'] == [
    'dword', 'string']
assert controls['18.6.14.1']['settings'][0]['comparator'] == 'hardened_unc'


# These destinations are pinned independently of the generated PDF index and
# are also checked against the installed Windows Server 2019 ADMX definitions.
canonical = json.loads((repo / 'tests/integration/targets'
                       / 'windows_ops_test_windows_manage_cis/files/2019'
                       / 'canonical_registry.json').read_text())
for expected in canonical:
    settings = controls[expected['rule_id']]['settings']
    observed = [{key: setting[key] for key in ['path', 'name', 'value']}
                for setting in settings]
    assert observed == expected['settings'], (
        'Canonical registry mismatch: ' + expected['rule_id'])
