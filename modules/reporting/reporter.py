"""Report builder generating Markdown reports."""


def packing_status(meta):
    if not meta.get("packing_assessed", meta.get("is_pe")):
        return "Packing not assessed"
    if meta.get("is_likely_packed"):
        return "Likely packed or encrypted"
    return "No packing indicators detected"


def build_markdown_report(meta, iocs=None):
    if iocs is None:
        iocs = meta.get("iocs")
    md = []
    md.append(f"# Malware Analysis Report: {meta.get('filename', 'Unknown')}\n")
    md.append("## Executive Summary")
    md.append(f"- **File Name:** `{meta.get('filename')}`")
    md.append(f"- **File Size:** {meta.get('filesize', 0):,} bytes")
    md.append(f"- **Architecture:** {meta.get('architecture', 'Unknown')}")
    md.append(f"- **Compile Timestamp:** {meta.get('compile_time', 'N/A')}")
    md.append(f"- **Overall Entropy:** {meta.get('overall_entropy', 0.0)} / 8.0")
    md.append(f"- **Packing Status:** {packing_status(meta)}\n")

    for warning in meta.get("analysis_warnings", []):
        md.append(f"> **Analysis warning:** {warning}\n")

    md.append("## Hashes")
    md.append(f"- **MD5:** `{meta.get('md5')}`")
    md.append(f"- **SHA1:** `{meta.get('sha1')}`")
    md.append(f"- **SHA256:** `{meta.get('sha256')}`")
    if meta.get("imphash"):
        md.append(f"- **ImpHash:** `{meta.get('imphash')}`")
    md.append("")

    if meta.get("capabilities"):
        md.append("## Behavioral Capabilities (Static Import Mapping)")
        for cat, apis in meta["capabilities"].items():
            md.append(f"- **{cat}:** `{', '.join(apis)}`")
        md.append("")

    if meta.get("suspicious_indicators"):
        md.append("## Suspicious Indicators & Triage Alerts")
        for alert in meta["suspicious_indicators"]:
            md.append(f"- ⚠️ {alert}")
        md.append("")

    md.append("## PE Section Table")
    md.append("| Name | Virtual Addr | Raw Size | Entropy | Flags |")
    md.append("| :--- | :--- | :--- | :--- | :--- |")
    for sec in meta.get("sections", []):
        flags = []
        if sec.get("executable"): flags.append("EXEC")
        if sec.get("writable"): flags.append("WRITE")
        md.append(f"| `{sec['name']}` | `{sec['virtual_address']}` | {sec['raw_size']:,} | {sec['entropy']} | {','.join(flags) or 'RO'} |")
    md.append("")

    if meta.get("imports"):
        md.append("## Key Imported Libraries & APIs")
        for dll, funcs in sorted(meta["imports"].items()):
            md.append(f"### `{dll}` ({len(funcs)} imports)")
            if len(funcs) <= 12:
                for func in funcs:
                    md.append(f"- `{func}`")
            else:
                for func in funcs[:8]:
                    md.append(f"- `{func}`")
                md.append(f"- *... and {len(funcs)-8} more functions*")
            md.append("")

    if iocs and any(iocs.values()):
        md.append("## Indicators of Compromise (IOCs)")
        for category, items in iocs.items():
            if items:
                md.append(f"### {category.upper()}")
                for item in items:
                    md.append(f"- `{item}`")
        md.append("")

    return "\n".join(md)
