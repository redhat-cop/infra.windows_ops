"""Discover the complete Windows suite without provisioning any guests."""

import json
import re
import subprocess


def generate_matrix():
    """Use ansible-test's OS-aware selection for every supported version."""
    matrix = {}
    for version in ('2019', '2022', '2025'):
        output = subprocess.check_output([
            'ansible-test', 'windows-integration', '--list-targets',
            '--controller', 'docker:default',
            '--target', (f'remote:windows/{version},connection=winrm+https,'
                         'provider=default'),
        ], text=True)
        targets = sorted(set(output.splitlines()))
        if not targets:
            raise RuntimeError(f'No Windows {version} targets discovered')
        for index, target in enumerate(targets):
            if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_-]*', target):
                raise RuntimeError(f'Invalid test target: {target!r}')
            matrix[f'Windows_{version}_{index}'] = {
                'windowsVersion': version,
                'testTarget': target,
                # This test removes HTTPS listeners while testing WinRM.
                'windowsConnection': (
                    'winrm+http'
                    if target == 'windows_ops_test_windows_manage_winrm'
                    else 'winrm+https'
                ),
            }
    return matrix


if __name__ == '__main__':
    result = generate_matrix()
    print(f'Discovered {len(result)} Windows target/OS jobs')
    print('##vso[task.setvariable variable=windowsMatrix;isOutput=true]'
          + json.dumps(result, separators=(',', ':')))
