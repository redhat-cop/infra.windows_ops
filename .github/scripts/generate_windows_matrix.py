"""Discover Windows integration coverage for GitHub-hosted runners."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

from integration_selection import NAME, changed_files, select_targets


REBOOT_TARGETS = {
    'windows_ops_test_windows_manage_hostname':
        'Changes the hostname and reboots the runner during test and cleanup.',
    'windows_ops_test_windows_manage_reboot':
        'Reboots the runner, stopping the Actions agent and WSL controller.',
}


def discover_windows():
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
    if any(not NAME.fullmatch(t) for t in targets):
        raise RuntimeError('Malformed Windows target discovery output')
    return targets


def generate_matrix(targets=None):
    """Expand selected targets to supported OS jobs."""
    if targets is None:
        targets = discover_windows()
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
    return {'include': matrix}, unsupported


if __name__ == '__main__':
    mode = os.environ['INTEGRATION_SCOPE']
    if mode not in ('changed', 'full'):
        raise ValueError('Unknown integration scope: ' + mode)
    files = None
    if mode == 'changed':
        files = changed_files(os.environ['PR_BASE_SHA'],
                              os.environ['PR_HEAD_SHA'])
    windows = discover_windows()
    controller = subprocess.check_output([
        'ansible-test', 'integration', '--list-targets', '--python', 'default',
    ], text=True).splitlines()
    selection = select_targets(Path.cwd(), windows, controller, files)
    matrix, unsupported = generate_matrix(selection['windows'])
    coverage = {'matrix': matrix, 'unsupported': unsupported,
                'selection': selection,
                'windows2019': 'No GitHub-hosted Windows Server 2019 image',
                'wslFullCycle': 'Not enabled: reboots/removes the controller'}
    Path('integration-coverage.json').write_text(
        json.dumps(coverage, indent=2) + '\n')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        output.write('matrix=' + json.dumps(matrix) + '\n')
        output.write('unsupported=' + json.dumps(unsupported) + '\n')
        output.write('controller_targets=' +
                     json.dumps(selection['controller']) + '\n')
        for key, enabled in (
                ('has_windows', bool(matrix['include'])),
                ('has_controller', bool(selection['controller'])),
                ('run_preflight', selection['preflight'])):
            output.write(f'{key}={str(enabled).lower()}\n')
        output.write('scope=' + selection['scope'] + '\n')
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
        count = len(matrix['include'])
        summary.write('## Integration selection\n\n'
                      f'Scope: {selection["scope"]}.\n\n'
                      f'Scheduled: {count} target/OS jobs.\n\n'
                      f'Controller targets: {selection["controller"]}.\n\n'
                      f'Runner preflights: {selection["preflight"]}.\n\n')
        for reason in selection['reasons']:
            summary.write('- ' + reason + '\n')
        summary.write('\n'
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
