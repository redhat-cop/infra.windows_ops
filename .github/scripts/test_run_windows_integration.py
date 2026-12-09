"""Check CI status, test selection, and result/credential cleanup."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('run-windows-integration.sh').resolve()


class RunnerTests(unittest.TestCase):
    def run_fixture(self, *, selection='fixture', status=0, results=True,
                    target='fixture', version='2022'):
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
                'printf "%s\\n" "$@" > executed\n'
                + ('mkdir -p tests/output/junit\n'
                   'echo "<testsuite/>" > tests/output/junit/result.xml\n'
                   if results else '')
                + f'exit {status}\n')
            fake.chmod(0o755)
            workspace = root / 'workspace'
            workspace.mkdir()
            environment = dict(os.environ, CONTROLLER_ROOT=str(root),
                               GITHUB_WORKSPACE=str(workspace),
                               TEST_TARGET=target, WINDOWS_VERSION=version)
            result = subprocess.run(['bash', str(SCRIPT)], env=environment,
                                    capture_output=True, text=True,
                                    check=False)
            executed = collection / 'executed'
            self.arguments = executed.read_text().splitlines() \
                if executed.exists() else []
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

    def test_preserves_2025_stig_opt_in_cases_only_on_2025(self):
        target = 'windows_ops_test_windows_manage_stig'
        extra = {'stig_2025_assessment', 'stig_2025_runtime',
                 'stig_2025_allowed_alternative'}
        for version in ('2022', '2025'):
            with self.subTest(version=version):
                self.assertEqual(self.run_fixture(selection=target,
                                                  target=target,
                                                  version=version),
                                 (0, False, True, True))
                tags = set(self.arguments[
                    self.arguments.index('--tags') + 1].split(','))
                self.assertIn(f'stig_{version}_focused', tags)
                self.assertIn(f'stig_{version}_lockout', tags)
                if version == '2025':
                    self.assertTrue(extra <= tags)
                else:
                    self.assertFalse(extra & tags)

    def test_other_targets_do_not_receive_stig_tags(self):
        self.assertEqual(self.run_fixture(version='2025'),
                         (0, False, True, True))
        self.assertEqual(self.arguments[self.arguments.index('--tags') + 1],
                         'all')
