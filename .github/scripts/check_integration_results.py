"""Validate required jobs and allow only explicitly unselected job skips."""

import json
import os


def check_results(jobs):
    """A skipped required job, cancellation or discovery failure fails CI."""
    discovery = jobs['discover']
    if discovery['result'] != 'success':
        raise RuntimeError('Integration target discovery did not pass')
    flags = {'controller': 'has_controller', 'windows': 'has_windows',
             'preflight': 'run_preflight'}
    for name, flag in flags.items():
        value = discovery['outputs'][flag]
        if value not in ('true', 'false'):
            raise ValueError('Invalid integration selection flag: ' + flag)
        expected = 'success' if value == 'true' else 'skipped'
        if jobs[name]['result'] != expected:
            raise RuntimeError(f'{name}: expected {expected}, '
                               f'got {jobs[name]["result"]}')


if __name__ == '__main__':
    results = json.loads(os.environ['JOB_RESULTS'])
    check_results(results)
    outputs = results['discover']['outputs']
    message = 'All selected, supported integration jobs passed.'
    if outputs['has_windows'] == outputs['has_controller'] == 'false':
        message = 'No supported content integration jobs were selected.'
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
        summary.write(message + '\n\n'
                      f'Scope: {outputs["scope"]}. '
                      'Unselected jobs were deliberately skipped. '
                      'This does not imply the full collection passed on a '
                      'PR with a limited selection.\n\n'
                      'Reboot/hostname tests, Windows Server 2019 and the '
                      'destructive WSL cycle remain unsupported. See the '
                      'discovery coverage manifest.\n')
