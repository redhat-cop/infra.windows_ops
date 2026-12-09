"""Prevent accidental green results when a required selection did not run."""

import copy
import unittest
from unittest.mock import patch

from check_integration_results import check_results
from run_controller_integration import run_targets


def jobs(controller='false', windows='false', preflight='false'):
    flags = {'has_controller': controller, 'has_windows': windows,
             'run_preflight': preflight}
    return {'discover': {'result': 'success', 'outputs': flags},
            **{name: {'result': 'success' if required == 'true' else 'skipped'}
               for name, required in (('controller', controller),
                                      ('windows', windows),
                                      ('preflight', preflight))}}


class ResultTests(unittest.TestCase):
    def test_deliberate_docs_ci_only_and_content_selections(self):
        for flags in ((), ('false', 'false', 'true'),
                      ('false', 'true', 'false'),
                      ('true', 'false', 'false'), ('true', 'true', 'true')):
            with self.subTest(flags=flags):
                check_results(jobs(*flags))

    def test_required_failures_cancellations_and_skips_fail(self):
        for name in ('discover', 'controller', 'windows', 'preflight'):
            for result in ('failure', 'cancelled', 'skipped'):
                with self.subTest(name=name, result=result):
                    state = jobs('true', 'true', 'true')
                    state[name]['result'] = result
                    with self.assertRaises(RuntimeError):
                        check_results(state)

    def test_unselected_failures_or_invalid_flags_are_not_ignored(self):
        state = jobs()
        state['controller']['result'] = 'failure'
        with self.assertRaises(RuntimeError):
            check_results(state)
        invalid = copy.deepcopy(jobs())
        invalid['discover']['outputs']['has_controller'] = ''
        with self.assertRaises(ValueError):
            check_results(invalid)


class ControllerTests(unittest.TestCase):
    @patch('run_controller_integration.subprocess.call', return_value=7)
    @patch('run_controller_integration.subprocess.check_output')
    def test_explicit_selection_preserves_test_failure(self, discover, run):
        discover.return_value = 'catalog\n'
        self.assertEqual(run_targets(['catalog']), 7)
        self.assertEqual(run.call_args.args[0][2], 'catalog')
        self.assertIn('--continue-on-error', run.call_args.args[0])

    @patch('run_controller_integration.subprocess.call')
    @patch('run_controller_integration.subprocess.check_output')
    def test_invalid_selection_never_runs(self, discover, run):
        for targets in ([], 'catalog', ['bad target'], [None]):
            with self.subTest(targets=targets):
                with self.assertRaises(ValueError):
                    run_targets(targets)
        discover.return_value = 'catalog\nother\n'
        with self.assertRaises(RuntimeError):
            run_targets(['catalog'])
        run.assert_not_called()
