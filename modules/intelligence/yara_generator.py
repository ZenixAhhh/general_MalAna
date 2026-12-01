"""Automatic draft YARA rule generator for analyzed samples."""

import re
from datetime import datetime, timezone


def _escape_yara_str(value):
    """Escape a string for safe inclusion inside a YARA double-quoted literal."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def generate_yara_rule(sample_meta, rule_name=None, author="Antigravity"):
    """Generate a clean, readable draft YARA rule based on static metadata."""
    if not rule_name:
        clean_name = re.sub(r'[^a-zA-Z0-9_]', '_', sample_meta.get('filename', 'sample'))
        rule_name = f"rule_{clean_name}"

    sha256 = sample_meta.get("sha256", "N/A")
    md5 = sample_meta.get("md5", "N/A")
    filesize = sample_meta.get("filesize", 0)
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    string_lines = []

    # Add section names as strings if interesting
    sec_count = 0
    for sec in sample_meta.get("sections", []):
        name = sec.get("name", "").strip()
        if name and name not in [".text", ".data", ".rdata"]:
            string_lines.append(f'        $sec_{sec_count} = "{_escape_yara_str(name)}" fullword ascii')
            sec_count += 1

    # Add up to 6 unique matched capability APIs
    api_count = 0
    seen_apis = set()
    for apis in (sample_meta.get("capabilities") or {}).values():
        for api in apis:
            api_key = str(api).strip()
            if api_key and api_key.lower() not in seen_apis:
                seen_apis.add(api_key.lower())
                string_lines.append(f'        $api_{api_count} = "{_escape_yara_str(api_key)}" ascii nocase')
                api_count += 1
                if api_count >= 6:
                    break
        if api_count >= 6:
            break

    # Add up to 6 unique network/string IOCs (URLs, domains, IPs)
    ioc_count = 0
    seen_iocs = set()
    iocs_dict = sample_meta.get("iocs") or {}
    for category in ("urls", "domains", "ips"):
        for item in iocs_dict.get(category, []):
            ioc_val = str(item).strip()
            if ioc_val and ioc_val not in seen_iocs:
                seen_iocs.add(ioc_val)
                string_lines.append(f'        $ioc_{ioc_count} = "{_escape_yara_str(ioc_val)}" ascii')
                ioc_count += 1
                if ioc_count >= 6:
                    break
        if ioc_count >= 6:
            break

    rule = f"""rule {rule_name}
{{
    meta:
        description = "Detects {sample_meta.get('filename', 'sample')} based on static attributes"
        author = "{author}"
        date = "{created}"
        sha256 = "{sha256}"
        md5 = "{md5}"
"""

    if string_lines:
        rule += "\n    strings:\n" + "\n".join(string_lines) + "\n"

    conditions = [
        "uint16(0) == 0x5A4D",
        f"filesize > {max(0, filesize - 10000)} and filesize < {filesize + 20000}",
    ]
    if sec_count > 0:
        conditions.append("any of ($sec_*)")
    if api_count > 0:
        conditions.append("any of ($api_*)")
    if ioc_count > 0:
        conditions.append("any of ($ioc_*)")

    rule += "\n    condition:\n        " + " and\n        ".join(conditions) + "\n}\n"
    return rule
