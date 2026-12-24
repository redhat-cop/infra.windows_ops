"""Discover Windows integration coverage for GitHub-hosted runners."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

from integration_selection import (NAME, changed_files, galaxy_packaging_only,
                                   select_targets)
from windows_compatibility import (VERSIONS, load_compatibility,
                                   select_windows_versions)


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


HOSTED_RUNNERS = {'2022': 'windows-2022', '2025': 'windows-2025'}
PREFLIGHT_TARGET = 'windows_ops_test_windows_manage_file_create'


def generate_matrix(targets=None, compatibility=None, affected=None):
    """Intersect affected versions with declared target compatibility."""
    if targets is None:
        targets = discover_windows()
    if compatibility is None:
        compatibility = load_compatibility(Path.cwd(), targets)['targets']
    matrix = []
    unsupported = []
    for target in sorted(targets):
        supported = compatibility[target]
        requested = supported if affected is None else affected[target]
        if not set(requested) <= set(supported):
            raise ValueError('Selected incompatible Windows version: ' +
                             target)
        for version in VERSIONS:
            if version not in requested:
                continue
            entry = {'version': version, 'target': target}
            if version not in HOSTED_RUNNERS:
                unsupported.append(dict(
                    entry, reason='No GitHub-hosted Windows Server ' +
                    version + ' image'))
            elif target in REBOOT_TARGETS:
                unsupported.append(dict(entry, reason=REBOOT_TARGETS[target]))
            else:
                matrix.append(dict(entry, runner=HOSTED_RUNNERS[version]))
    return {'include': matrix}, unsupported


def generate_preflight_matrix(enabled, compatibility):
    """Runner preflights obey the file-creation target's compatibility too."""
    if not enabled:
        return {'include': []}
    matrix, _unsupported = generate_matrix([PREFLIGHT_TARGET], compatibility)
    if not matrix['include']:
        raise ValueError('No compatible hosted runner for required preflights')
    return matrix


if __name__ == '__main__':
    mode = os.environ['INTEGRATION_SCOPE']
    if mode not in ('changed', 'full'):
        raise ValueError('Unknown integration scope: ' + mode)
    files = None
    packaging_only = set()
    if mode == 'changed':
        base = os.environ['PR_BASE_SHA']
        head = os.environ['PR_HEAD_SHA']
        files = changed_files(base, head)
        if 'galaxy.yml' in files and galaxy_packaging_only(base, head):
            packaging_only = {'galaxy.yml'}
    windows = discover_windows()
    controller = subprocess.check_output([
        'ansible-test', 'integration', '--list-targets', '--python', 'default',
    ], text=True).splitlines()
    compatibility = load_compatibility(Path.cwd(), windows)
    selection = select_targets(Path.cwd(), windows, controller, files,
                               packaging_only=packaging_only)
    selection['windows_versions'] = select_windows_versions(
        Path.cwd(), windows, controller, selection, compatibility, files)
    matrix, unsupported = generate_matrix(
        selection['windows'], compatibility['targets'],
        selection['windows_versions'])
    preflight_matrix = generate_preflight_matrix(
        selection['preflight'], compatibility['targets'])
    coverage = {'matrix': matrix, 'unsupported': unsupported,
                'preflight_matrix': preflight_matrix,
                'selection': selection,
                'compatibility': compatibility['targets'],
                'windows2019': 'No GitHub-hosted Windows Server 2019 image',
                'wslFullCycle': 'Not enabled: reboots/removes the controller'}
    Path('integration-coverage.json').write_text(
        json.dumps(coverage, indent=2) + '\n')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        output.write('matrix=' + json.dumps(matrix) + '\n')
        output.write('preflight_matrix=' +
                     json.dumps(preflight_matrix) + '\n')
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
        summary.write('\nOnly declared compatible target/OS pairs are '
                      'eligible. PRs additionally filter by affected OS.\n\n'
                      '| Target | Supported OS | Selected OS |\n'
                      '| --- | --- | --- |\n')
        for target in selection['windows']:
            supported = ', '.join(compatibility['targets'][target])
            selected = ', '.join(selection['windows_versions'][target])
            summary.write(f'| {target} | {supported} | '
                          f'{selected or "None affected"} |\n')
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
