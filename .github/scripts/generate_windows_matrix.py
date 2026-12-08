"""Discover Windows integration coverage for GitHub-hosted runners."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


REBOOT_TARGETS = {
    'windows_ops_test_windows_manage_hostname':
        'Changes the hostname and reboots the runner during test and cleanup.',
    'windows_ops_test_windows_manage_reboot':
        'Reboots the runner, stopping the Actions agent and WSL controller.',
}


def generate_matrix():
    """Discover without contacting a Windows host or a provisioning service."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.winrm') as inventory:
        inventory.write('[windows]\nci ansible_host=127.0.0.1\n')
        inventory.flush()
        output = subprocess.check_output([
            'ansible-test', 'windows-integration', '--list-targets',
            '--inventory', inventory.name, '--python', 'default',
        ], text=True)
    targets = sorted(set(output.splitlines()))
    if not targets:
        raise RuntimeError('No Windows integration targets discovered')
    if any(not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_-]*', t)
           for t in targets):
        raise RuntimeError('Malformed Windows target discovery output')
    matrix = []
    unsupported = []
    for version in ('2022', '2025'):
        for target in targets:
            entry = {'runner': f'windows-{version}', 'version': version,
                     'target': target}
            if target in REBOOT_TARGETS:
                unsupported.append(dict(entry, reason=REBOOT_TARGETS[target]))
            else:
                matrix.append(entry)
    if not matrix:
        raise RuntimeError('No targets can run on hosted Windows runners')
    return {'include': matrix}, unsupported


if __name__ == '__main__':
    matrix, unsupported = generate_matrix()
    coverage = {'matrix': matrix, 'unsupported': unsupported,
                'windows2019': 'No GitHub-hosted Windows Server 2019 image',
                'wslFullCycle': 'Not enabled: reboots/removes the controller'}
    Path('integration-coverage.json').write_text(
        json.dumps(coverage, indent=2) + '\n')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        output.write('matrix=' + json.dumps(matrix) + '\n')
        output.write('unsupported=' + json.dumps(unsupported) + '\n')
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
        count = len(matrix['include'])
        summary.write('## Windows integration coverage\n\n'
                      f'Scheduled: {count} target/OS jobs.\n\n'
                      'Unsupported tests are not executed or counted as '
                      'passed.'
                      '\n\n| OS | Target | Reason |\n| --- | --- | --- |\n')
        for entry in unsupported:
            summary.write(f'| {entry["version"]} | {entry["target"]} | '
                          f'{entry["reason"]} |\n')
        summary.write('\nWindows Server 2019 is not covered: GitHub does not '
                      'provide that hosted runner image.\n\n'
                      'The WSL target uses its existing check-mode default; '
                      'the destructive install/uninstall cycle is not enabled.'
                      '\n')
    for entry in unsupported:
        print(f'::warning title=Unsupported integration target::'
              f'Windows {entry["version"]}: {entry["target"]}: '
              f'{entry["reason"]}')
