"""Bind the 2019 certificate reader to full pins in the DISA XML."""

import gzip
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

root = Path(sys.argv[1]).resolve()
role = root / "roles/windows_manage_stig"
path = (
    root
    / "tests/integration/targets/windows_ops_test_windows_manage_stig"
    / "files/2019/U_MS_Windows_Server_2019_STIG_V3R9_Manual-xccdf.xml.gz"
)
document = ET.fromstring(gzip.decompress(path.read_bytes()))
ns = {"x": document.tag.split("}")[0].strip("{")}
source = {
    g.attrib["id"]: g.find("x:Rule", ns)
    for g in document.findall("x:Group", ns)
}
reader = (role / "files/2019/certificates_2019.ps1").read_text()
expected_counts = {"V-205648": 4, "V-205649": 1, "V-205650": 2}
for vid, expected in expected_counts.items():
    check = source[vid].findtext("x:check/x:check-content", namespaces=ns)
    source_pins = set(
        re.findall(r"Thumbprint:\s*([0-9A-F]{40})(?![0-9A-F])", check)
    )
    branch = re.search(r"'" + vid + r"' \{(.*?)\n    \}", reader, re.S)
    assert branch, vid
    native_pins = set(
        re.findall(r"thumbprint = '([0-9A-F]{40})'", branch.group(1))
    )
    assert len(native_pins) == expected
    assert native_pins == source_pins, vid
    assert not re.search(r"thumbprint = '[0-9A-F]{1,39}'", branch.group(1))
assert "::Cert)" in reader
assert "$certificate.HasPrivateKey" in reader
assert "'Disallowed'" in reader and "'Root'" in reader
print(
    json.dumps(
        {"rules": 3, "source_pins": 7, "complete_source_identities": True}
    )
)
