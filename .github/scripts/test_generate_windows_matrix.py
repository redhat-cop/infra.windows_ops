"""Regressions for hosted-runner coverage and explicit omissions."""

import subprocess
import unittest
from unittest.mock import patch

from generate_windows_matrix import REBOOT_TARGETS, generate_matrix


class MatrixTests(unittest.TestCase):
    @patch('generate_windows_matrix.subprocess.check_output')
    def test_new_targets_run_on_both_windows_versions(self, discover):
        discover.return_value = 'existing_target\nnew_target\n'
        matrix, unsupported = generate_matrix()
        self.assertEqual(unsupported, [])
        self.assertEqual(
            {(job['runner'], job['target']) for job in matrix['include']},
            {(f'windows-{version}', target)
             for version in ('2022', '2025')
             for target in ('existing_target', 'new_target')},
        )
        command = discover.call_args.args[0]
        self.assertIn('--list-targets', command)
        self.assertIn('--inventory', command)
        self.assertNotIn('--target', command)

    @patch('generate_windows_matrix.subprocess.check_output')
    def test_reboot_targets_are_reported_but_not_run(self, discover):
        discover.return_value = 'normal_target\n' + '\n'.join(REBOOT_TARGETS)
        matrix, unsupported = generate_matrix()
        self.assertEqual(len(matrix['include']), 2)
        self.assertEqual(len(unsupported), 4)
        self.assertEqual({job['target'] for job in unsupported},
                         set(REBOOT_TARGETS))
        self.assertTrue(all(job['reason'] for job in unsupported))

    @patch('generate_windows_matrix.subprocess.check_output')
    def test_discovery_failure_is_not_success(self, discover):
        discover.side_effect = subprocess.CalledProcessError(1, 'ansible-test')
        with self.assertRaises(subprocess.CalledProcessError):
            generate_matrix()

    @patch('generate_windows_matrix.subprocess.check_output')
    def test_empty_or_invalid_discovery_fails(self, discover):
        for output in ('', 'not a target\n'):
            with self.subTest(output=output):
                discover.return_value = output
                with self.assertRaises(RuntimeError):
                    generate_matrix()

    def test_deliberately_unselected_targets_do_not_broaden_the_matrix(self):
        self.assertEqual(generate_matrix([]), ({'include': []}, []))

    def test_only_unsupported_changes_are_reported_without_execution(self):
        matrix, unsupported = generate_matrix(sorted(REBOOT_TARGETS))
        self.assertEqual(matrix, {'include': []})
        self.assertEqual(len(unsupported), 4)
