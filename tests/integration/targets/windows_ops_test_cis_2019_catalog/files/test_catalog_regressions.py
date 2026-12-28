"""Reject coordinated catalog/index errors using independent destinations."""

import gzip
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import yaml

repo = Path(sys.argv[1]).resolve()
target = Path('tests/integration/targets/windows_ops_test_cis_2019_catalog')
catalog = Path('roles/windows_manage_cis/vars/cis_2019_v5_0_1.yml')
canonical = Path('tests/integration/targets/'
                 'windows_ops_test_windows_manage_cis/files/2019/'
                 'canonical_registry.json')
mistakes = [
    ('18.9.7.2', 'Device Metadata', 'DeviceMetadata'),
    ('18.9.20.1.13', 'Windows Error Reporting', 'Windows ErrorReporting'),
    ('18.10.58.2', 'Internet Explorer', 'InternetExplorer'),
]
with tempfile.TemporaryDirectory(prefix='cis2019-regressions-') as directory:
    root = Path(directory)
    for relative in [catalog, canonical,
                     Path('roles/windows_manage_cis/docs/'
                          'windows-server-2019/coverage.md'),
                     target / 'files/validate_catalog.py',
                     target / 'files/source-index.json.gz']:
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / relative, destination)
    data = yaml.safe_load((root / catalog).read_text())
    proof_path = root / target / 'files/source-index.json.gz'
    proof = json.loads(gzip.decompress(proof_path.read_bytes()))
    for rule_id, correct, wrong in mistakes:
        mutated = json.loads(json.dumps(data))
        source = json.loads(json.dumps(proof))
        control = next(c for c in mutated['windows_manage_cis__catalog']
                       if c['rule_id'] == rule_id)
        setting = control['settings'][0]
        setting['path'] = setting['path'].replace(correct, wrong)
        source['reviewed_registry_settings'][rule_id] = control['settings']
        (root / catalog).write_text(yaml.safe_dump(mutated, sort_keys=False))
        proof_path.write_bytes(gzip.compress(json.dumps(source).encode()))
        result = subprocess.run(
            [sys.executable, str(root / target / 'files/validate_catalog.py'),
             str(root)], capture_output=True, text=True, check=False)
        assert result.returncode != 0, rule_id
        assert 'Canonical registry mismatch: ' + rule_id in result.stderr, (
            result.stderr)
print(json.dumps({'coordinated_path_regressions_rejected': len(mistakes)}))
