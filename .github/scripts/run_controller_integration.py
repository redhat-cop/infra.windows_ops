"""Prepare exactly the controller integration targets selected by discovery."""

import json
import os
import subprocess

from integration_selection import NAME


def prepare_targets(targets):
    """Reject empty/broadened selections and return the exact target list."""
    if not isinstance(targets, list) or not targets or any(
            not isinstance(target, str) or not NAME.fullmatch(target)
            for target in targets):
        raise ValueError('Expected explicit controller integration targets')
    selected = subprocess.check_output([
        'ansible-test', 'integration', *targets,
        '--list-targets', '--python', 'default',
    ], text=True).splitlines()
    if set(selected) != set(targets):
        raise RuntimeError('Controller target selection changed unexpectedly')
    return list(targets)


if __name__ == '__main__':
    targets = prepare_targets(json.loads(os.environ['CONTROLLER_TARGETS']))
    for target in targets:
        print(target)
