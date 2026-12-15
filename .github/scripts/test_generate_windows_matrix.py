"""Regressions for compatible OS pairs and explicit hosted-runner omissions."""

import subprocess
import unittest
from unittest.mock import patch

from generate_windows_matrix import (PREFLIGHT_TARGET, REBOOT_TARGETS,
                                     generate_matrix,
                                     generate_preflight_matrix)


class MatrixTests(unittest.TestCase):
    def test_daily_runs_each_target_only_on_its_supported_versions(self):
        support = {'server_2022': ['2022'], 'server_2025': ['2025'],
                   'shared': ['2022', '2025']}
        matrix, unsupported = generate_matrix(list(support), support)
        self.assertEqual(unsupported, [])
        self.assertEqual(
            {(job['runner'], job['target']) for job in matrix['include']},
            {('windows-2022', 'server_2022'), ('windows-2025', 'server_2025'),
             ('windows-2022', 'shared'), ('windows-2025', 'shared')})

    def test_pr_intersects_affected_versions_with_compatibility(self):
        support = {'stig': ['2019', '2022', '2025'], 'other': ['2025']}
        affected = {'stig': ['2022'], 'other': []}
        matrix, unsupported = generate_matrix(list(support), support, affected)
        self.assertEqual(matrix['include'], [
            {'runner': 'windows-2022', 'version': '2022', 'target': 'stig'}])
        self.assertEqual(unsupported, [])

    def test_incompatible_os_cannot_be_forced_into_a_job(self):
        with self.assertRaisesRegex(ValueError, 'incompatible'):
            generate_matrix(['test'], {'test': ['2022']}, {'test': ['2025']})

    @patch('generate_windows_matrix.subprocess.check_output')
    def test_discovery_retains_the_compatibility_mapping(self, discover):
        discover.return_value = 'existing_target\nnew_target\n'
        matrix, unsupported = generate_matrix(
            compatibility={'existing_target': ['2022'],
                           'new_target': ['2025']})
        self.assertEqual(unsupported, [])
        self.assertEqual(len(matrix['include']), 2)
        self.assertEqual(matrix['include'][1]['version'], '2025')
        command = discover.call_args.args[0]
        self.assertIn('--list-targets', command)
        self.assertIn('--inventory', command)
        self.assertNotIn('--target', command)

    def test_reboot_targets_report_only_their_supported_versions(self):
        support = {target: ['2022'] for target in REBOOT_TARGETS}
        matrix, unsupported = generate_matrix(list(support), support)
        self.assertEqual(matrix['include'], [])
        self.assertEqual(len(unsupported), 2)
        self.assertEqual({job['target'] for job in unsupported},
                         set(REBOOT_TARGETS))
        self.assertTrue(all(job['reason'] for job in unsupported))
        self.assertTrue(all(job['version'] == '2022' for job in unsupported))

    def test_2019_is_reported_without_substituting_another_os(self):
        matrix, unsupported = generate_matrix(['old'], {'old': ['2019']})
        self.assertEqual(matrix, {'include': []})
        self.assertEqual(unsupported, [{
            'target': 'old', 'version': '2019',
            'reason': 'No GitHub-hosted Windows Server 2019 image'}])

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
        self.assertEqual(generate_matrix([], {}), ({'include': []}, []))

    def test_preflights_obey_compatibility_instead_of_a_static_os_matrix(self):
        support = {PREFLIGHT_TARGET: ['2022']}
        matrix = generate_preflight_matrix(True, support)
        self.assertEqual(matrix['include'], [{
            'runner': 'windows-2022', 'version': '2022',
            'target': PREFLIGHT_TARGET}])
        self.assertEqual(generate_preflight_matrix(False, support),
                         {'include': []})

    def test_unavailable_required_preflight_is_not_silently_skipped(self):
        with self.assertRaisesRegex(ValueError, 'required preflights'):
            generate_preflight_matrix(True, {PREFLIGHT_TARGET: ['2019']})
