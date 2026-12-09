"""Verify provisioning retries remain bounded and preserve command failures."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('retry-setup.sh').resolve()


class SetupRetryTests(unittest.TestCase):
    def run_fixture(self, failures):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / 'download'
            fake.write_text(
                '#!/usr/bin/env bash\n'
                '[[ "$#" == 2 && "$1" == --destination && '
                '"$2" == "collection path" ]] || exit 9\n'
                'echo "$*" >> "$RETRY_LOG"\n'
                'count=$(wc -l < "$RETRY_LOG")\n'
                f'if (( count <= {failures} )); then exit 7; fi\n')
            fake.chmod(0o755)
            sleeper = root / 'sleep'
            sleeper.write_text('#!/usr/bin/env bash\nexit 0\n')
            sleeper.chmod(0o755)
            log = root / 'attempts'
            environment = dict(os.environ, RETRY_LOG=str(log),
                               PATH=os.pathsep.join(
                                   (str(root), os.environ['PATH'])))
            result = subprocess.run(
                ['bash', str(SCRIPT), str(fake), '--destination',
                 'collection path'], env=environment,
                capture_output=True, text=True, check=False)
            return result.returncode, log.read_text().splitlines()

    def test_success_runs_once(self):
        status, attempts = self.run_fixture(0)
        self.assertEqual(status, 0)
        self.assertEqual(attempts, ['--destination collection path'])

    def test_transient_download_failure_recovers(self):
        status, attempts = self.run_fixture(2)
        self.assertEqual(status, 0)
        self.assertEqual(len(attempts), 3)

    def test_persistent_failure_preserves_status_after_three_attempts(self):
        status, attempts = self.run_fixture(10)
        self.assertEqual(status, 7)
        self.assertEqual(len(attempts), 3)
