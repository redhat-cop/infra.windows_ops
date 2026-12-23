# GNU General Public License v3.0+
"""Read SCAP identities and validate pinned assessment receipts."""

import re
import xml.etree.ElementTree as ET
from zipfile import ZipFile, is_zipfile


MAX_XML_BYTES = 32 * 1024 * 1024
XCCDF_NAMESPACES = (
    "http://checklists.nist.gov/xccdf/1.1",
    "http://checklists.nist.gov/xccdf/1.2",
)
RESULT_STATUSES = frozenset(
    (
        "pass",
        "fail",
        "error",
        "unknown",
        "notapplicable",
        "notchecked",
        "notselected",
        "informational",
        "fixed",
    )
)


def read_document(path):
    """Read one bounded XML document without extracting archive members."""
    if is_zipfile(path):
        with ZipFile(path) as archive:
            members = [
                i
                for i in archive.infolist()
                if not i.is_dir() and i.filename.lower().endswith(".xml")
            ]
            if len(members) != 1:
                raise ValueError(
                    "Expected exactly one SCAP XML archive member"
                )
            member = members[0]
            if member.file_size > MAX_XML_BYTES:
                raise ValueError("SCAP XML exceeds the supported size limit")
            document = archive.read(member)
    else:
        with open(path, "rb") as stream:
            document = stream.read(MAX_XML_BYTES + 1)
    if len(document) > MAX_XML_BYTES:
        raise ValueError("SCAP XML exceeds the supported size limit")
    # Expat rejects external references. Also reject DTD/entity declarations,
    # including UTF-16/32 input; do not accept internal entity expansion.
    if re.search(
        rb"<!\s*(?:DOCTYPE|ENTITY)\b",
        document.replace(b"\x00", b""),
        re.IGNORECASE,
    ):
        raise ValueError("DTD and entity declarations are not allowed")
    return ET.fromstring(document)


def inspect_scap(
    path,
    benchmark_id,
    benchmark_version,
    profile_id="",
    results=False,
    expected_rules=None,
    expected_targets=None,
):
    """Validate pinned benchmark identity and optionally a complete result."""
    root = read_document(path)
    benchmarks = [
        node
        for node in root.iter()
        if node.tag in tuple(f"{{{ns}}}Benchmark" for ns in XCCDF_NAMESPACES)
    ]
    if len(benchmarks) != 1:
        raise ValueError("Expected exactly one XCCDF benchmark")
    benchmark = benchmarks[0]
    namespace = benchmark.tag.split("}", 1)[0] + "}"
    version = (benchmark.findtext(namespace + "version") or "").strip()
    if benchmark.get("id") != benchmark_id or version != benchmark_version:
        raise ValueError(
            "SCAP benchmark identity/version does not match "
            "the pinned manifest"
        )
    rules = [node.get("id", "") for node in benchmark.iter(namespace + "Rule")]
    if (
        not rules
        or any(not rule for rule in rules)
        or len(rules) != len(set(rules))
    ):
        raise ValueError(
            "SCAP rule definitions are empty, unnamed or duplicated"
        )
    profiles = [
        node.get("id", "") for node in benchmark.findall(namespace + "Profile")
    ]
    if profile_id and profile_id not in profiles:
        raise ValueError(
            "The selected profile is not declared by this benchmark"
        )
    tests = list(benchmark.iter(namespace + "TestResult"))
    metadata = dict(
        benchmark_id=benchmark_id,
        benchmark_version=version,
        title=(benchmark.findtext(namespace + "title") or "").strip(),
        rule_ids=sorted(rules),
        rule_count=len(rules),
        profile_ids=profiles,
        result_count=0,
        target="",
        statuses={},
    )
    if not results:
        if tests:
            raise ValueError(
                "A result document cannot substitute "
                "for source benchmark content"
            )
        return metadata
    if len(tests) != 1:
        raise ValueError("Expected exactly one XCCDF TestResult")
    test = tests[0]
    selected_profile = test.find(namespace + "profile")
    if profile_id and (
        selected_profile is None or selected_profile.get("idref") != profile_id
    ):
        raise ValueError("Result profile does not match the requested profile")
    targets = [
        (node.text or "").strip()
        for node in test.findall(namespace + "target")
    ]
    permitted = {
        target.lower().rstrip(".") for target in (expected_targets or [])
    }
    if not targets or any(not target for target in targets):
        raise ValueError("Result has no target identity")
    if permitted and any(
        target.lower().rstrip(".") not in permitted for target in targets
    ):
        raise ValueError("Result target does not match the assessed host")
    rows = list(test.findall(namespace + "rule-result"))
    identities = [row.get("idref", "") for row in rows]
    if not identities or len(identities) != len(set(identities)):
        raise ValueError("Result rule identities are empty or duplicated")
    source_rules = set(expected_rules if expected_rules is not None else rules)
    if set(identities) != source_rules or not source_rules.issubset(rules):
        raise ValueError(
            "Result is partial or contains rules outside the pinned benchmark"
        )
    statuses = {}
    for row in rows:
        status = (row.findtext(namespace + "result") or "").strip()
        if status not in RESULT_STATUSES:
            raise ValueError(
                "Result contains an absent or unsupported assessment status"
            )
        statuses[status] = statuses.get(status, 0) + 1
    metadata.update(
        result_count=len(rows), target=targets[0], statuses=statuses
    )
    return metadata
