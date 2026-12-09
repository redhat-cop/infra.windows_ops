"""Validate registry descriptors against independent XCCDF check tables."""
import re


def validate_registry_semantics(rule, check, os_version):
    """Fail closed on unknown tables or lost compound source requirements."""
    vid = rule["stig_id"]
    assert not re.search(r"\bicacls\b|existing.log ACL", check, re.I), vid
    runtime = (
        "vbs" if "VirtualizationBasedSecurityStatus" in check else
        "credential_guard" if "SecurityServicesRunning" in check else None
    )
    assert rule.get("runtime_check") == runtime, vid
    hive = re.search(
        r"^\s*Registry\s*Hive\s*:?\s*(HKEY_\w+)", check, re.M
    )
    path = re.search(
        r"^\s*Registry\s*Path\s*:?\s*([^\r\n]+)", check, re.M
    )
    assert hive and hive[1] == "HKEY_LOCAL_MACHINE" and path, vid
    blocks = re.split(
        r"^\s*Value\s*Name\s*:?\s*(\S[^\r\n]*)", check, flags=re.M
    )
    names = [blocks[i].strip() for i in range(1, len(blocks), 2)]
    assert names == [s["name"] for s in rule["settings"]], vid
    for index, setting in enumerate(rule["settings"]):
        block = blocks[index * 2 + 2]
        kind = re.search(
            r"^\s*(?:Value\s*)?Type\s*:?\s*(REG_\w+)", block, re.M
        )
        value = re.search(
            r"^\s*Value(?!\s*(?:Name|Type))\s*:?\s*(\S[^\r\n]*)",
            block, re.M,
        )
        assert kind and value, (vid, setting["name"])
        assert setting["path"].removeprefix("HKLM:").strip("\\") == (
            path[1].strip().strip("\\")
        ), vid
        assert setting["type"] == {
            "REG_DWORD": "dword", "REG_SZ": "string"
        }[kind[1]], vid
        lines = [value[1]]
        # Consecutive alternatives are part of the Value field. Stop before
        # prose such as the explicit Internet-mode prohibition or a legend.
        for line in block[value.end():].splitlines():
            if not line.strip():
                continue
            if re.match(r"^\s*0x[0-9a-f]+\s*\(", line, re.I):
                lines.append(line)
            else:
                break
        text = "\n".join(lines)
        absent = bool(
            re.search(
                r"if the registry value name below does not exist,\s*"
                r"this is not a finding", check, re.I,
            ) or re.search(
                r"or if the Value Name does not exist", text, re.I
            )
        )
        assert setting["allow_absent"] == absent, vid
        if setting["name"] == "LegalNoticeText":
            assert setting["comparator"] == "banner", vid
            assert setting["canonical_text"] == (
                "You are accessing" + check.split("You are accessing", 1)[1]
            ).strip(), vid
            continue
        if setting["name"] in [r"\\*\NETLOGON", r"\\*\SYSVOL"]:
            assert setting["comparator"] == "hardened_path", vid
            source_tokens = set(re.sub(r"\s", "", text).lower().split(","))
            assert source_tokens == {
                "requiremutualauthentication=1", "requireintegrity=1"
            }, vid
            assert set(setting["data"].lower().split(",")) == (
                source_tokens
            ), vid
            continue
        numbers = [
            int(n, 16) for n in re.findall(r"0x([0-9a-f]+)", text, re.I)
        ]
        if not numbers:
            numbers = [int(n) for n in re.findall(r"\b[0-9]+\b", text)]
        comparator = (
            "minimum" if re.search(r"or\s+greater", text, re.I) else
            "maximum" if re.search(r"or\s+less", text, re.I) else
            "one_of" if len(set(numbers)) > 1 else "equal"
        )
        assert setting["comparator"] == comparator, (vid, text)
        if comparator == "one_of":
            assert sorted(map(int, setting["allowed"])) == (
                sorted(set(numbers))
            ), vid
            assert int(setting["data"]) in numbers, vid
        elif "{{" in str(setting["data"]):
            assert rule["rule_version"].endswith("CC-000280"), vid
            assert setting["name"] == "MaxSize", vid
            assert setting["data"] == (
                "{{ windows_manage_stig_" + os_version
                + "_security_log_size_kb | int }}"
            ), vid
            assert "example" in check.lower(), vid
        elif numbers:
            assert int(setting["data"]) == numbers[0], vid
        else:
            assert setting["data"] == text.strip(), vid
        if comparator == "maximum":
            minimum = 1 if re.search(
                r"(?:not|excluding)\s*[\"']?0", text, re.I
            ) else 0
            assert setting.get("minimum", 0) == minimum, vid
