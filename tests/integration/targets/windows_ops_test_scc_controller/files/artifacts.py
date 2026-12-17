"""Create inert archive fixtures, never an executable scanner."""

import hashlib
import io
import json
import sys
from pathlib import Path
from zipfile import ZipFile

root = Path(sys.argv[1])
executable = b"inert test data; not a Windows executable"
portable = io.BytesIO()
with ZipFile(portable, "w") as archive:
    archive.writestr("portable/cscc.exe", executable)
package = root / "bundle.zip"
with ZipFile(package, "w") as archive:
    archive.writestr("bundle/portable.zip", portable.getvalue())


def sha(value):
    """Digest fixture bytes independently of production acquisition code."""
    return hashlib.sha256(value).hexdigest()


manifest = {
    "scanner": {
        "version": "fixture",
        "url": "https://invalid.example.test/scanner.zip",
        "filename": "bundle.zip",
        "sha256": sha(package.read_bytes()),
        "portable_archive": "bundle/portable.zip",
        "portable_sha256": sha(portable.getvalue()),
        "portable_directory": "portable",
        "executable_sha256": sha(executable),
    }
}
(root / "manifest.json").write_text(json.dumps({"scc_artifacts": manifest}))
