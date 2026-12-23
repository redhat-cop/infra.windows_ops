"""Build complete synthetic receipts from official source metadata.

These are synthetic outcomes, never evidence of a server's compliance.
"""

import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

source, output, year = sys.argv[1:]
with ZipFile(source) as archive:
    member = next(n for n in archive.namelist() if n.lower().endswith(".xml"))
    root = ET.fromstring(archive.read(member))
root = next(node for node in root.iter() if node.tag.endswith("}Benchmark"))
ns = root.tag.split("}", 1)[0] + "}"
test = ET.SubElement(
    root,
    ns + "TestResult",
    {
        "id": "independent_test_receipt",
        "end-time": "2026-12-17T12:00:00Z",
    },
)
ET.SubElement(
    test, ns + "profile", idref="xccdf_mil.disa.stig_profile_MAC-1_Classified"
)
ET.SubElement(test, ns + "target").text = "fixture-" + year + ".example.test"
statuses = [
    "pass",
    "fail",
    "error",
    "notchecked",
    "notapplicable",
    "informational",
    "unknown",
    "fixed",
    "notselected",
]
counts = dict.fromkeys(statuses, 0)
expected = []
for index, group in enumerate(root.iter(ns + "Group")):
    for rule in group.findall(ns + "Rule"):
        status = statuses[index % len(statuses)]
        counts[status] += 1
        row = ET.SubElement(test, ns + "rule-result", idref=rule.attrib["id"])
        ET.SubElement(row, ns + "result").text = status
        if status != "notselected":
            expected.append(group.attrib["id"].rsplit("_", 1)[-1])
path = Path(output)
ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
path.with_suffix(".expected.json").write_text(
    json.dumps(
        {
            "control_ids": expected,
            "statuses": counts,
            "rule_count": sum(counts.values()),
        }
    )
)
# Damage only the outcome/profile/target in separate owned copies.
for name in ["partial", "target", "profile", "duplicate"]:
    copy = ET.fromstring(ET.tostring(root))
    result = copy.find(ns + "TestResult")
    if name == "partial":
        result.remove(result.find(ns + "rule-result"))
    elif name == "target":
        result.find(ns + "target").text = "wrong.example.test"
    elif name == "profile":
        result.find(ns + "profile").set("idref", "wrong_profile")
    elif name == "duplicate":
        result.append(
            ET.fromstring(ET.tostring(result.find(ns + "rule-result")))
        )
    ET.ElementTree(copy).write(str(path) + "." + name)
