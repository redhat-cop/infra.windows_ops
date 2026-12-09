"""Run exactly the controller integration targets selected by discovery."""

import json
import os
from pathlib import Path
import subprocess

from integration_selection import NAME


def run_targets(targets):
    """Reject empty/broadened selections and preserve test failures."""
    if not isinstance(targets, list) or not targets or any(
            not isinstance(t, str) or not NAME.fullmatch(t) for t in targets):
        raise ValueError('Expected explicit controller integration targets')
    selected = subprocess.check_output([
        'ansible-test', 'integration', *targets,
        '--list-targets', '--python', 'default',
    ], text=True).splitlines()
    if set(selected) != set(targets):
        raise RuntimeError('Controller target selection changed unexpectedly')
    return subprocess.call([
        'ansible-test', 'integration', *targets, '--controller',
        'docker:default', '--requirements', '--continue-on-error',
        '--color', '-v',
    ])


if __name__ == '__main__':
    status = run_targets(json.loads(os.environ['CONTROLLER_TARGETS']))
    if status == 0 and not list(Path('tests/output/junit').glob('*.xml')):
        raise RuntimeError('Controller integration produced no JUnit results')
    raise SystemExit(status)
