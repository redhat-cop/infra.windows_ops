"""Verify the 2022 catalog against the independently pinned PDF index."""

import gzip
import hashlib
import json
import sys
from pathlib import Path

import yaml

repo = Path(sys.argv[1]).resolve()
data = yaml.safe_load((repo / 'roles/windows_manage_cis/vars'
                       / 'cis_2022_v5_1_0.yml').read_text())
source = json.loads(gzip.decompress(
    (Path(__file__).parent / 'source-index.json.gz').read_bytes()
))
metadata = data['windows_manage_cis__benchmark']
actual = data['windows_manage_cis__catalog']
assert len(actual) == len({r['rule_id'] for r in actual}) == 408
assert metadata['version'] == '5.1.0'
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
                               'registry', 'host_assessment',
                               'registry_group', 'security_policy']
    if control['kind'] == 'account_policy':
        reviewed = source['reviewed_account_settings'][control['rule_id']]
        assert control['key'] == reviewed['key']
        assert control['comparator'] == reviewed['comparator']
        assert control['source_bound'] == reviewed['bound']
        assert control['assessment'] == 'Automated'
    elif control['kind'] == 'security_policy':
        reviewed = source['reviewed_host_assessments'][control['rule_id']]
        assert reviewed['mechanism'] == 'security_policy'
        for field in ['key', 'value']:
            assert control[field] == reviewed[field]
        assert control['section'] == 'System Access'
        assert control['comparator'] == 'equal'
        assert control['source_bound'] == 0
        assert control['requires_disruption_approval'] is True
        assert control['remediation_scope'] == (
            'configured_host_security_policy')
    elif control['kind'] == 'audit_policy':
        reviewed = source['reviewed_audit_settings'][control['rule_id']]
        for field in ['subcategory', 'subcategory_guid', 'comparator',
                      'required_flags']:
            assert control[field] == reviewed[field], control['rule_id']
        assert control['assessment'] == 'Automated'
        assert 'Level 1 - Member Server' in control['profiles']
    elif control['kind'] == 'registry':
        if control['rule_id'] in source['reviewed_registry_settings']:
            reviewed = source['reviewed_registry_settings'][control['rule_id']]
        else:
            original = source['reviewed_host_assessments'][control['rule_id']]
            assert original['mechanism'] == 'registry'
            assert len(original['settings']) == 1
            setting = original['settings'][0]
            assert setting['type'] in ('REG_DWORD', 'REG_SZ', 'REG_MULTI_SZ')
            assert setting['comparison'] in (
                'equal', 'range', 'one_of', 'absent', 'set')
            if setting['comparison'] == 'absent':
                assert setting['value'] is None
            elif setting['type'] == 'REG_MULTI_SZ':
                assert setting['comparison'] == 'set'
                assert isinstance(setting['value'], list)
                assert all(isinstance(v, str) for v in setting['value'])
                assert not setting.get('conditional_services')
            elif setting['type'] == 'REG_DWORD':
                assert isinstance(setting['value'], int)
                assert not isinstance(setting['value'], bool)
            else:
                assert isinstance(setting['value'], str)
            assert not (setting['name'].lower() == 'start' and
                        '\\services\\' in setting['path'].lower())
            assert control['requires_disruption_approval'] is True
            assert control['remediation_scope'] == 'configured_host_registry'
            reviewed = {
                'path': setting['path'], 'name': setting['name'],
                'registry_type': {
                    'REG_DWORD': 'dword', 'REG_SZ': 'string',
                    'REG_MULTI_SZ': 'multistring',
                }[setting['type']],
                'expected_type': setting['type'], 'value': setting['value'],
            }
            if control['rule_id'] == '18.9.26.5':
                assert control['comparison'] == 'range'
                assert control['maximum'] == 64
            elif control['rule_id'] == '18.9.26.6':
                assert control['comparison'] == 'laps_password_age'
                assert control['dependency'] == {
                    'path': setting['path'], 'name': 'BackupDirectory'}
            elif 'comparison' in control:
                assert control['comparison'] == setting['comparison']
            else:
                assert setting['comparison'] in ('equal', 'dword_or_string')
            if setting['comparison'] == 'dword_or_string':
                assert setting['type'] == 'REG_DWORD'
                assert setting['value'] == 1
            for bound in ('minimum', 'maximum', 'options'):
                if control['rule_id'] == '18.9.26.5' and bound == 'maximum':
                    continue
                assert control.get(bound) == setting.get(bound)
        for field in ['path', 'name', 'registry_type', 'expected_type',
                      'value']:
            assert control[field] == reviewed[field], control['rule_id']
        assert control['assessment'] == 'Automated'
    elif control['kind'] == 'registry_group':
        reviewed = source['reviewed_host_assessments'][control['rule_id']]
        assert reviewed['mechanism'] == 'registry'
        assert control['settings'] == reviewed['settings']
        assert len(control['settings']) > 1
        assert control['requires_disruption_approval'] is True
        assert control['remediation_scope'] == 'configured_host_registry'
        for setting in control['settings']:
            assert setting['comparison'] in ('equal', 'dword_or_string')
            if setting['comparison'] == 'dword_or_string':
                assert setting['type'] == 'REG_DWORD'
                assert setting['value'] == 1
            assert setting['type'] in ('REG_DWORD', 'REG_SZ')
            if setting['type'] == 'REG_DWORD':
                assert isinstance(setting['value'], int)
                assert not isinstance(setting['value'], bool)
            else:
                assert isinstance(setting['value'], str)
    elif control['kind'] == 'host_assessment':
        assert control['automation_status'] == 'implemented_assessment'
        assert control['rule_id'] in source['reviewed_host_assessments']
    else:
        assert control['manual_reason']
        assert control['automation_status'] in [
            'source_manual', 'manual_decision', 'outside_supported_profile']
for label, expected in source['member_profiles'].items():
    profiles = {label}
    if label == 'Level 2 - Member Server':
        profiles.add('Level 1 - Member Server')
    selected = {r['rule_id'] for r in actual if set(r['profiles']) & profiles}
    assert selected == set(expected), label
assert len(source['member_profiles']['Level 1 - Member Server']) == 299
assert len(source['member_profiles']['Level 2 - Member Server']) == 371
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
print(json.dumps({'source_rules': 408, 'l1_member': 299, 'l2_member': 371,
                  'implemented_account_controls': 9,
                  'implemented_audit_controls': 27}))

assert controls['1.1.6']['kind'] == 'registry'
assert controls['1.1.6']['name'] == 'RelaxMinimumPasswordLengthLimits'
assert controls['1.1.7']['key'] == 'ClearTextPassword'
assert sum(r['kind'] == 'registry' for r in actual) == 264
assert metadata['implemented_registry_rules'] == 264
assert metadata['implemented_read_only_assessments'] == 41
assert metadata['implemented_registry_groups'] == 8
assert metadata['implemented_security_policy_rules'] == 2
assert sum(r['kind'] == 'security_policy' for r in actual) == 2
assert sum(r['kind'] == 'registry_group' for r in actual) == 8

# Procedures cover the pinned source, rather than merely counting headings.
coverage_root = repo / 'roles/windows_manage_cis/docs/windows-server-2022'
coverage = json.loads((coverage_root / 'coverage.json').read_text())
assert coverage['version'] == metadata['version']
assert coverage['pdf_sha256'] == source['pdf_sha256']
entries = coverage['controls']
assert len(entries) == len({r['rule_id'] for r in entries}) == 408
assert {r['rule_id'] for r in entries} == set(index)
for entry in entries:
    control = controls[entry['rule_id']]
    assert entry['profiles'] == control['profiles']
    assert entry['source_pdf_page'] == control['source_pdf_page']
    assert entry['assessment'] == control['assessment']
    expected = ('implemented_assessment'
                if control['kind'] == 'host_assessment' else
                'implemented' if control['kind'] != 'manual' else
                'source_manual' if control['assessment'] == 'Manual' else
                'manual_decision' if any(p in control['profiles'] for p in [
                    'Level 1 - Member Server', 'Level 2 - Member Server']) else
                'outside_supported_profile')
    assert entry['implementation'] == control['automation_status'] == expected
    assert entry['documentation'] == control['documentation']
    relative, anchor = entry['documentation'].split('#')
    document = (repo / relative).resolve()
    assert document.is_relative_to(coverage_root.resolve())
    content = document.read_text()
    marker = '<a id="' + anchor + '"></a>'
    assert content.count(marker) == 1
    section = content.split(marker)[1].split('<a id=')[0]
    assert control['title'] in section
    procedures = section.split('```text\n')
    assert len(procedures) == 3, entry['rule_id']
    for key, procedure in zip(['audit', 'remediation'], procedures[1:]):
        excerpt = procedure.split('\n```')[0]
        assert hashlib.sha256(excerpt.encode()).hexdigest() == (
            source['runbook_sections'][entry['rule_id']][key + '_sha256']
        ), entry['rule_id']
print(json.dumps({'documented_source_rules': len(entries),
                  'documented_l1_member': 299,
                  'documented_l2_member': 371}))

# The descriptors are reviewed source mappings, not executable catalog text.
host_data = yaml.safe_load((repo / 'roles/windows_manage_cis/vars'
                           / 'assessment_2022.yml').read_text())
descriptors = host_data['windows_manage_cis__host_descriptors']
assert len(descriptors) == len({d['rule_id'] for d in descriptors}) == 41
assert {d['rule_id'] for d in descriptors} == {
    c['rule_id'] for c in actual if c['kind'] == 'host_assessment'}
for descriptor in descriptors:
    reviewed = dict(descriptor)
    identity = reviewed.pop('rule_id')
    assert reviewed == source['reviewed_host_assessments'][identity], identity
    assert controls[identity]['kind'] == 'host_assessment'
    if descriptor['mechanism'] == 'registry':
        assert descriptor['settings']
        for setting in descriptor['settings']:
            assert setting['path'].startswith('HKLM:\\')
            assert setting['name']
assert sum(c['automation_status'] == 'manual_decision'
           for c in actual) == 18
assert sum(c['automation_status'] == 'outside_supported_profile'
           for c in actual) == 37
for label in ['Level 1 - Member Server', 'Level 2 - Member Server']:
    profiles = {label, 'Level 1 - Member Server'}
    selected = [c for c in actual if set(c['profiles']) & profiles]
    expected_manual = 16 if label.startswith('Level 1') else 20
    assert sum(c['kind'] == 'manual' for c in selected) == expected_manual
    assert all(c['automation_status'] != 'automation_pending'
               for c in selected)

# Keep each native parameter below Windows PowerShell event-log entry limits.
for offset in range(0, len(descriptors), 32):
    payload = json.dumps(descriptors[offset:offset + 32])
    assert len(payload) < 24000

# Any exact-rule/category subset must also fit, not only the default ordering.
largest = sorted(descriptors, key=lambda d: len(json.dumps(d)), reverse=True)
assert len(json.dumps(largest[:32])) < 24000

# Public input names are an interface, separate from publisher values.
registry_guide = (coverage_root / 'registry_remediation.md').read_text()
documented_inputs = {}
for line in registry_guide.splitlines():
    cells = [part.strip() for part in line.split('|')]
    if len(cells) == 4 and cells[1] in controls:
        documented_inputs[cells[1]] = cells[2].strip('`')
actual_inputs = {c['rule_id']: c['override_variable'] for c in actual
                 if 'override_variable' in c}
assert actual_inputs == documented_inputs
assert len(actual_inputs) == 18
for identity in actual_inputs:
    control = controls[identity]
    assert control['override_kind'] in ('integer', 'boolean', 'retention')
    assert isinstance(control['override_invert'], bool)
    comparison = control.get('comparison', 'equal')
    if comparison == 'range':
        expected = ('minimum' if control['maximum'] == 4294967295
                    else 'maximum')
    else:
        expected = {'equal': 'equal', 'one_of': 'allowed'}[comparison]
    assert control['override_comparator'] == expected
