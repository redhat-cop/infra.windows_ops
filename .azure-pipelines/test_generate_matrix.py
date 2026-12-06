"""Regressions for CI coverage discovery and failure propagation."""

import subprocess
import unittest
from unittest.mock import patch

from generate_matrix import generate_matrix


class MatrixTests(unittest.TestCase):
    @patch('generate_matrix.subprocess.check_output')
    def test_new_target_is_scheduled_on_every_os(self, discover):
        discover.return_value = 'existing_target\nnew_target\n'
        matrix = generate_matrix()
        self.assertEqual(len(matrix), 6)
        self.assertEqual(
            {(entry['windowsVersion'], entry['testTarget'])
             for entry in matrix.values()},
            {(version, target) for version in ('2019', '2022', '2025')
             for target in ('existing_target', 'new_target')},
        )
        for version, call in zip(('2019', '2022', '2025'),
                                 discover.call_args_list):
            command = call.args[0]
            self.assertIn('--list-targets', command)
            self.assertIn(f'remote:windows/{version},connection=winrm+https,'
                          'provider=default', command)

    @patch('generate_matrix.subprocess.check_output')
    def test_winrm_listener_tests_use_http(self, discover):
        discover.return_value = (
            'windows_ops_test_windows_manage_stig\n'
            'windows_ops_test_windows_manage_winrm\n'
        )
        for entry in generate_matrix().values():
            connection = ('winrm+http'
                          if entry['testTarget'].endswith('_winrm')
                          else 'winrm+https')
            self.assertEqual(entry['windowsConnection'], connection)

    @patch('generate_matrix.subprocess.check_output')
    def test_os_specific_selection_is_preserved(self, discover):
        discover.side_effect = ['common\nonly_2019\n', 'common\n', 'common\n']
        matrix = generate_matrix()
        self.assertEqual(
            [entry['windowsVersion'] for entry in matrix.values()
             if entry['testTarget'] == 'only_2019'], ['2019'],
        )

    @patch('generate_matrix.subprocess.check_output')
    def test_discovery_errors_fail_instead_of_publishing_partial_matrix(
            self, discover):
        discover.side_effect = [
            'existing_target\n',
            subprocess.CalledProcessError(1, 'ansible-test'),
        ]
        with self.assertRaises(subprocess.CalledProcessError):
            generate_matrix()

    @patch('generate_matrix.subprocess.check_output')
    def test_empty_or_malformed_discovery_fails(self, discover):
        for output in ('', 'existing_target\nnot a target\n'):
            with self.subTest(output=output):
                discover.return_value = output
                with self.assertRaises(RuntimeError):
                    generate_matrix()
