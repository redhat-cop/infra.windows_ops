"""Check CI status, test selection, and result/credential cleanup."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('run-windows-integration.sh').resolve()


class RunnerTests(unittest.TestCase):
    def run_fixture(self, *, selection='fixture', status=0, results=True,
                    target='fixture', version='2022', fail_phase='',
                    missing_phase='', diagnostic_status=0):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            collection = root / 'ansible_collections/infra/windows_ops'
            tests = collection / 'tests'
            (tests / 'integration').mkdir(parents=True)
            inventory = tests / 'integration/inventory.winrm'
            inventory.write_text('temporary test credentials')
            binaries = root / 'ansible-test-venv/bin'
            binaries.mkdir(parents=True)
            (binaries / 'activate').write_text(
                f'export PATH={shlex.quote(str(binaries))}:"$PATH"\n')
            fake = binaries / 'ansible-test'
            fake.write_text(
                '#!/usr/bin/env bash\n'
                'if [[ " $* " == *" --list-targets "* ]]; then\n'
                f'  printf "%s\\n" {shlex.quote(selection)}\n'
                '  exit 0\n'
                'fi\n'
                'printf "%s\\n" "$@" > invocation\n'
                '[[ -f tests/integration/inventory.winrm ]] || exit 99\n'
                'phase=default\n'
                '[[ " $* " != *stig_2022_catalog_only* ]] || phase=catalog\n'
                '[[ " $* " != *stig_2022_fixtures_only* ]] || phase=fixtures\n'
                '[[ " $* " != *stig_2025_catalog_only* ]] || phase=catalog\n'
                '[[ " $* " != *stig_2025_fixtures_only* ]] || phase=fixtures\n'
                'printf "%s\\n" "$phase" >> executed\n'
                + ('mkdir -p tests/output/junit\n'
                   f'if [[ "$phase" != {shlex.quote(missing_phase)} ]]; then\n'
                   '  printf \'<testsuite name="%s"/>\\n\' "$phase" '
                   '> tests/output/junit/result.xml\n'
                   'fi\n'
                   if results else '')
                + f'[[ "$phase" != {shlex.quote(fail_phase)} ]] || exit 7\n'
                + f'exit {status}\n')
            fake.chmod(0o755)
            for command in ('free', 'dmesg', 'ps'):
                helper = binaries / command
                helper.write_text(
                    '#!/usr/bin/env bash\n'
                    f'echo "{command} diagnostic fixture"\n'
                    f'exit {diagnostic_status}\n')
                helper.chmod(0o755)
            workspace = root / 'workspace'
            workspace.mkdir()
            environment = dict(os.environ, CONTROLLER_ROOT=str(root),
                               GITHUB_WORKSPACE=str(workspace),
                               TEST_TARGET=target, WINDOWS_VERSION=version)
            result = subprocess.run(['bash', str(SCRIPT)], env=environment,
                                    capture_output=True, text=True,
                                    check=False)
            invocation = collection / 'invocation'
            self.arguments = (invocation.read_text().splitlines()
                              if invocation.exists() else [])
            self.diagnostics = {
                p.name: p.read_text() for p in
                (workspace / 'controller-diagnostics').glob('*.log')}

            self.phases = ((collection / 'executed').read_text().splitlines()
                           if (collection / 'executed').exists() else [])
            self.artifacts = {
                path.name: path.read_text()
                for path in (workspace / 'integration-results').glob('*.xml')
            }
            return (result.returncode, inventory.exists(),
                    (workspace / 'integration-results/result.xml').exists(),
                    (collection / 'executed').exists())

    def test_success_copies_junit_and_removes_credentials(self):
        self.assertEqual(self.run_fixture(), (0, False, True, True))

    def test_failure_preserves_exit_status_and_junit(self):
        self.assertEqual(self.run_fixture(status=7), (7, False, True, True))

    def test_missing_junit_fails_even_if_command_succeeds(self):
        self.assertEqual(self.run_fixture(results=False),
                         (1, False, False, True))

    def test_empty_or_broadened_selection_does_not_run_tests(self):
        for selection in ('', 'fixture\nanother_target'):
            with self.subTest(selection=selection):
                self.assertEqual(self.run_fixture(selection=selection),
                                 (1, False, False, False))

    def test_full_2022_suite_covers_each_focused_fixture_once(self):
        tasks = (SCRIPT.parents[2] / 'tests/integration/targets'
                 '/windows_ops_test_windows_manage_stig/tasks/2022')
        includes = r'ansible\.builtin\.include_tasks: (2022/\S+)'
        focused = re.findall(includes, (tasks / 'focused.yml').read_text())
        full = re.findall(includes, (tasks / 'main.yml').read_text())
        self.assertIn('2022/lockout.yml', focused)
        for fixture in focused:
            with self.subTest(fixture=fixture):
                self.assertEqual(full.count(fixture), 1)

    def test_2022_stig_split_preserves_full_coverage(self):
        target = 'windows_ops_test_windows_manage_stig'
        self.assertEqual(self.run_fixture(target=target, selection=target),
                         (0, False, False, True))
        tags = self.arguments[self.arguments.index('--tags') + 1]
        self.assertEqual(tags.split(','), [
            'all', 'stig_feature_info', 'stig_2022_fixtures_only'])

    def test_other_stig_versions_keep_their_explicit_fixture_tags(self):
        target = 'windows_ops_test_windows_manage_stig'
        for version in ('2019',):
            with self.subTest(version=version):
                self.assertEqual(self.run_fixture(
                    target=target, selection=target, version=version),
                    (0, False, True, True))
                tags = self.arguments[self.arguments.index('--tags') + 1]
                self.assertEqual(tags.split(','), [
                    'all', f'stig_{version}_focused',
                    f'stig_{version}_lockout', 'stig_feature_info'])
                self.assertFalse(self.diagnostics)

    def test_worker_failure_retains_diagnostics_without_claiming_junit(self):
        target = 'windows_ops_test_windows_manage_stig'
        self.assertEqual(self.run_fixture(
            target=target, selection=target, status=7, results=False),
            (7, False, False, True))
        self.assertTrue(self.diagnostics['kernel.log'])
        self.assertTrue(self.diagnostics['final-memory.log'])

    def test_diagnostic_failure_cannot_mask_the_test_exit_status(self):
        target = 'windows_ops_test_windows_manage_stig'
        self.assertEqual(self.run_fixture(
            target=target, selection=target, status=7, diagnostic_status=9),
            (7, False, False, True))
        self.assertIn('catalog-result.xml', self.artifacts)

    def test_split_stig_versions_use_fresh_processes_and_retain_results(self):
        target = 'windows_ops_test_windows_manage_stig'
        for version in ('2022', '2025'):
            with self.subTest(version=version):
                result = self.run_fixture(selection=target, target=target,
                                          version=version)
                self.assertEqual(result, (0, False, False, True))
                self.assertEqual(self.phases, ['catalog', 'fixtures'])
                self.assertEqual(self.artifacts, {
                    'catalog-result.xml': '<testsuite name="catalog"/>\n',
                    'fixtures-result.xml': '<testsuite name="fixtures"/>\n',
                })

    def test_split_stig_stops_on_failure_and_preserves_results(self):
        target = 'windows_ops_test_windows_manage_stig'
        for version in ('2022', '2025'):
            for phase, expected in [('catalog', ['catalog']),
                                    ('fixtures', ['catalog', 'fixtures'])]:
                with self.subTest(version=version, phase=phase):
                    result = self.run_fixture(selection=target, target=target,
                                              version=version,
                                              fail_phase=phase)
                    self.assertEqual(result[0:2], (7, False))
                    self.assertEqual(self.phases, expected)
                    self.assertEqual(set(self.artifacts),
                                     {f'{item}-result.xml'
                                      for item in expected})

    def test_prior_phase_junit_cannot_mask_missing_later_results(self):
        target = 'windows_ops_test_windows_manage_stig'
        for version in ('2022', '2025'):
            with self.subTest(version=version):
                result = self.run_fixture(selection=target, target=target,
                                          version=version,
                                          missing_phase='fixtures')
                self.assertEqual(result[0:2], (1, False))
                self.assertEqual(self.phases, ['catalog', 'fixtures'])
                self.assertEqual(set(self.artifacts),
                                 {'catalog-result.xml'})

    def test_other_stig_versions_run_once(self):
        target = 'windows_ops_test_windows_manage_stig'
        self.assertEqual(self.run_fixture(selection=target, target=target,
                                          version='2019'),
                         (0, False, True, True))
        self.assertEqual(self.phases, ['default'])
