"""Verify 2022 CIS runbooks survive the collection's actual build rules."""

import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

repo = Path(sys.argv[1]).resolve()
runbooks = repo / 'roles/windows_manage_cis/docs/windows-server-2022'
expected = [p for p in runbooks.iterdir() if p.is_file()]
assert len(expected) == 12, 'Expected the coverage mapping and all 11 runbooks'

with tempfile.TemporaryDirectory(prefix='cis-2022-package-') as directory:
    result = subprocess.run(
        [sys.executable, '-m', 'ansible.cli.galaxy', 'collection', 'build',
         str(repo), '--output-path', directory],
        cwd=repo, capture_output=True, text=True, check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    artifacts = list(Path(directory).glob('*.tar.gz'))
    assert len(artifacts) == 1, 'The build must produce exactly one collection'
    with tarfile.open(artifacts[0]) as artifact:
        documents = {}
        for source in expected:
            name = source.relative_to(repo).as_posix()
            member = artifact.extractfile(name)
            assert member is not None, name
            content = member.read()
            assert content == source.read_bytes(), name
            documents[name] = content.decode()
        coverage_path = (runbooks / 'coverage.json').relative_to(repo)
        coverage_path = coverage_path.as_posix()
        controls = json.loads(documents[coverage_path])['controls']
        assert len(controls) == 408
        for control in controls:
            document, anchor = control['documentation'].split('#')
            assert document in documents, control['rule_id']
            marker = '<a id="' + anchor + '"></a>'
            assert documents[document].count(marker) == 1

print(json.dumps({'documented_source_rules': len(controls),
                  'packaged_documents': len(documents)}))
