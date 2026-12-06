"""Exercise the actual pipeline shell command without provisioning Windows."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


class StigSelectionTests(unittest.TestCase):
    def pipeline_arguments(self, version, target):
        pipeline = yaml.safe_load(
            Path(__file__).with_name('azure-pipelines.yml').read_text()
        )
        job = next(j for j in pipeline['jobs']
                   if j['job'] == 'windows_integration')
        script = next(s['bash'] for s in job['steps'] if 'bash' in s)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / 'ansible-test'
            executable.write_text(
                f'#!{sys.executable}\n'
                'import json, os, pathlib, sys\n'
                'if sys.argv[1] == "windows-integration":\n'
                '    pathlib.Path(os.environ["STIG_CI_ARGS"]).write_text('
                'json.dumps(sys.argv[1:]))\n'
            )
            executable.chmod(0o755)
            capture = root / 'arguments.json'
            environment = dict(
                os.environ,
                PATH=str(root) + os.pathsep + os.environ['PATH'],
                WINDOWS_VERSION=version,
                TEST_TARGET=target,
                WINDOWS_CONNECTION='winrm+https',
                STIG_CI_ARGS=str(capture),
            )
            subprocess.run(['bash', '-c', script], env=environment,
                           check=True, capture_output=True, text=True)
            return json.loads(capture.read_text())

    def test_stig_full_and_focused_fixtures_are_selected_on_each_os(self):
        extra_2025 = {
            'stig_2025_assessment', 'stig_2025_runtime',
            'stig_2025_allowed_alternative',
        }
        for version in ('2019', '2022', '2025'):
            with self.subTest(version=version):
                arguments = self.pipeline_arguments(
                    version, 'windows_ops_test_windows_manage_stig'
                )
                self.assertEqual(arguments[1],
                                 'windows_ops_test_windows_manage_stig')
                tags = set(arguments[arguments.index('--tags') + 1].split(','))
                self.assertTrue({
                    'all', f'stig_{version}_focused',
                    f'stig_{version}_lockout', 'stig_feature_info',
                }.issubset(tags))
                self.assertEqual(tags & extra_2025,
                                 extra_2025 if version == '2025' else set())
                self.assertIn(
                    f'remote:windows/{version},connection=winrm+https,'
                    'provider=default', arguments,
                )
                self.assertIn('--junit', arguments)
                self.assertEqual(
                    arguments[arguments.index('--remote-terminate') + 1],
                    'always',
                )

    def test_other_targets_keep_their_default_selection(self):
        arguments = self.pipeline_arguments(
            '2025', 'windows_ops_test_windows_manage_file_create'
        )
        self.assertEqual(arguments[arguments.index('--tags') + 1], 'all')
