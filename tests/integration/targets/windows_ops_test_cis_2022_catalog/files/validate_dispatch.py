"""Exercise production OS routing without executing Windows policy."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

repo = Path(sys.argv[1]).resolve()
include_key = 'ansible.builtin.include_tasks'
role = repo / 'roles/windows_manage_cis/tasks/main.yml'
native = repo / ('tests/integration/targets/'
                 'windows_ops_test_windows_manage_cis/tasks/main.yml')
expected = {
    '2019': ['2019/main.yml'],
    '2022': ['2022/main.yml'],
    '2025': ['2025/main.yml'],
    'legacy': ['execute.yml'],
}
native_expected = {
    '2019': ['2019/password_policies.yml', '2019/audit_policies.yml',
             '2019/reports.yml', '2019/registry.yml'],
    '2022': ['2022/assessments.yml', '2022/registry_groups.yml',
             '2022/registry_sets.yml', '2022/registry_absence.yml',
             '2022/remote_shell_guard.yml', '2022/security_options.yml',
             'benchmark/password_policies.yml',
             'benchmark/audit_policies.yml', 'benchmark/reports.yml',
             '2022/registry.yml'],
    '2025': ['2025/benchmark/native_readers.yml',
             '2025/benchmark/password_policies.yml',
             '2025/benchmark/audit_policies.yml',
             '2025/benchmark/reports.yml', '2025/benchmark/registry.yml',
             '2025/benchmark/extended.yml', '2025/benchmark/mutations.yml'],
    'legacy': ['legacy.yml'],
}
cases = [('10.0.17763.1', '2019'), ('10.0.20348.1', '2022'),
         ('10.0.26100.1', '2025'), ('10.0.14393.1', 'legacy'),
         ('10.0.203480.1', 'legacy')]
plays = []
for path, selections in [(role, expected), (native, native_expected)]:
    routes = [t for t in yaml.safe_load(path.read_text()) if include_key in t]
    assert routes, str(path)
    for version, selected in cases:
        tasks = [{'name': 'Reset the route observations for this case',
                  'ansible.builtin.set_fact': {'cis_dispatch_selected': []}}]
        for route in routes:
            target = route[include_key]
            if isinstance(target, dict):
                target = target['file']
            tasks.append({
                'name': route['name'],
                'ansible.builtin.set_fact': {
                    'cis_dispatch_selected':
                        '{{ cis_dispatch_selected + ' +
                        json.dumps([target]) + ' }}',
                },
                'when': route['when'],
            })
        tasks.append({'name': 'Require exact and exclusive production routing',
                      'ansible.builtin.assert': {
                          'that': 'cis_dispatch_selected == cis_expected'}})
        plays.append({
            'name': str(path.relative_to(repo)) + ' ' + version,
            'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
            'vars': {'ansible_facts': {'distribution_version': version},
                     'cis_dispatch_selected': [],
                     'cis_expected': selections[selected]},
            'tasks': tasks,
        })
with tempfile.TemporaryDirectory(prefix='cis-2022-dispatch-') as directory:
    playbook = Path(directory) / 'routing.json'
    playbook.write_text(json.dumps(plays))
    config = Path(directory) / 'ansible.cfg'
    config.write_text('[defaults]\nstdout_callback = default\n')
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config),
                       ANSIBLE_STDOUT_CALLBACK='default')
    environment.pop('ANSIBLE_CALLBACKS_ENABLED', None)
    environment.pop('ANSIBLE_CALLBACK_WHITELIST', None)
    result = subprocess.run(
        [sys.executable, '-m', 'ansible.cli.playbook', '-i', 'localhost,',
         str(playbook)], capture_output=True, text=True, check=False,
        env=environment,
    )
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
print(json.dumps({'routing_cases': len(plays)}))
