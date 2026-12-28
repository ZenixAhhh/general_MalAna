"""Static Portable Executable (PE) analyzer with IAT, imphash, and capability detection."""

import os
import re
import struct
import math
import hashlib
from datetime import datetime, timezone

from modules.intelligence.ioc_extractor import IOCExtractor


def shannon_entropy(data):
    """Calculate Shannon entropy for a byte slice (0.0 to 8.0)."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    for count in counts:
        if count > 0:
            p = float(count) / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


SUSPICIOUS_APIS = {
    "Process Injection": [
        "virtualallocex", "writeprocessmemory", "createremotethread", "setthreadcontext",
        "queueuserapc", "ntmapviewofsection", "zwmapviewofsection", "rtlcreatethread"
    ],
    "Memory Manipulation": [
        "virtualalloc", "virtualprotect", "virtualprotectex", "heapcreate"
    ],
    "Dynamic API Resolution": [
        "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
        "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress"
    ],
    "Anti-Debugging & Evasion": [
        "isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstringa",
        "outputdebugstringw", "ntqueryinformationprocess", "zwqueryinformationprocess",
        "findwindowa", "findwindoww", "tickcount", "gettickcount", "queryperformancecounter"
    ],
    "Persistence": [
        "regsetvalueexa", "regsetvaluew", "regcreatekeyexa", "regcreatekeyw",
        "createservicea", "createservicew", "openscmanagera", "openscmanagerw"
    ],
    "Networking & C2": [
        "internetopena", "internetopenw", "internetconnecta", "internetconnectw",
        "httpopenrequesta", "httpopenrequestw", "httpsendrequesta", "httpsendrequestw",
        "urldownloadtofilea", "urldownloadtofilew", "wsastartup", "socket", "connect",
        "send", "recv", "gethostbyname"
    ],
    "Execution & Process Spawning": [
        "createprocessa", "createprocessw", "shellexecutea", "shellexecutew",
        "winexec", "system"
    ],
    "File & Directory Drop/Traversal": [
        "createfilea", "createfilew", "writefile", "copyfilea", "copyfilew",
        "movefilea", "movefilew", "findfirstfilea", "findnextfilea", "createfilemappinga"
    ],
    "Spyware / Keylogging": [
        "setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate"
    ]
}


class PEAnalyzer:
    def __init__(self, filepath):
        self.filepath = filepath
        self.filesize = os.path.getsize(filepath)
        self.data = None
        self.sections_raw = []

    def rva_to_offset(self, rva):
        """Translate Relative Virtual Address (RVA) to raw file offset."""
        for sec in self.sections_raw:
            v_addr = sec["v_addr"]
            v_size = sec["v_size"]
            raw_ptr = sec["raw_ptr"]
            raw_size = sec["raw_size"]
            # Some sections have v_size < raw_size or vice versa
            effective_size = max(v_size, raw_size)
            if v_addr <= rva < v_addr + effective_size:
                offset = raw_ptr + (rva - v_addr)
                if offset < len(self.data):
                    return offset
        return None

    def read_cstr(self, offset, max_len=256):
        """Read a null-terminated ASCII string from raw data."""
        if offset is None or offset >= len(self.data):
            return ""
        end = self.data.find(b"\x00", offset, offset + max_len)
        if end == -1:
            end = min(offset + max_len, len(self.data))
        return self.data[offset:end].decode("latin-1", errors="replace")

    def _extract_strings(self, min_len=6, max_strings=10000, warnings=None):
        """Limit new unique strings separately for each encoding."""
        if not self.data:
            return []

        ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}")
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode("ascii") + rb",}")

        strings = []
        seen = set()

        for encoding, pattern in (("ascii", ascii_re), ("utf-16le", utf16_re)):
            count = 0
            for match in pattern.finditer(self.data):
                value = match.group().decode(encoding)
                if value in seen:
                    continue
                if count >= max_strings:
                    if warnings is not None:
                        warnings.append(
                            f"{encoding.upper()} string extraction truncated at {max_strings:,} "
                            "unique strings. IOC results may be incomplete."
                        )
                    break
                seen.add(value)
                strings.append(value)
                count += 1

        return strings

    def analyze(self):
        with open(self.filepath, "rb") as f:
            self.data = f.read()
        self.sections_raw.clear()
        self.filesize = len(self.data)

        results = {
            "filename": os.path.basename(self.filepath),
            "filesize": self.filesize,
            "md5": hashlib.md5(self.data).hexdigest(),
            "sha1": hashlib.sha1(self.data).hexdigest(),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "is_pe": False,
            "packing_assessed": False,
            "architecture": "Unknown",
            "compile_time": None,
            "sections": [],
            "overall_entropy": shannon_entropy(self.data),
            "is_likely_packed": False,
            "imphash": None,
            "imports": {},
            "capabilities": {},
            "iocs": {},
            "analysis_warnings": [],
            "suspicious_indicators": []
        }

        def invalid(reason):
            results["suspicious_indicators"].append(reason)
            return results

        if self.data[:2] != b"MZ":
            return invalid("Not an MZ/PE executable")
        if len(self.data) < 64:
            return invalid("Truncated DOS header")
        pe_offset = struct.unpack_from("<I", self.data, 0x3C)[0]
        if pe_offset < 64 or self.data[pe_offset:pe_offset+4] != b"PE\x00\x00":
            return invalid("Missing PE signature at e_lfanew")
        if pe_offset + 24 > len(self.data):
            return invalid("Truncated COFF header")

        # COFF File Header
        coff_offset = pe_offset + 4
        machine, num_sections, timedate, _, _, opt_hdr_size, characteristics = struct.unpack_from(
            "<HHIIIHH", self.data, coff_offset
        )

        is_64bit = (machine == 0x8664)
        results["architecture"] = "x64 (64-bit)" if is_64bit else ("x86 (32-bit)" if machine == 0x014c else f"0x{machine:04x}")
        try:
            results["compile_time"] = datetime.fromtimestamp(timedate, timezone.utc).isoformat()
        except Exception:
            results["compile_time"] = f"Invalid/Anomalous ({timedate})"

        # Optional Header
        opt_hdr_offset = coff_offset + 20
        section_tbl_offset = opt_hdr_offset + opt_hdr_size
        if opt_hdr_size < 2 or section_tbl_offset > len(self.data):
            return invalid("Missing or truncated optional header")
        magic = struct.unpack_from("<H", self.data, opt_hdr_offset)[0]
        if magic not in (0x10b, 0x20b):
            return invalid("Unsupported optional header magic")
        is_pe32_plus = (magic == 0x20b)

        # Data directories offset
        # PE32: 96 bytes before DataDirectories. PE32+: 112 bytes before DataDirectories.
        dd_offset = opt_hdr_offset + (112 if is_pe32_plus else 96)
        if dd_offset > section_tbl_offset:
            return invalid("Optional header too small for PE format")
        directory_count = struct.unpack_from("<I", self.data, dd_offset - 4)[0]
        if dd_offset + directory_count * 8 > section_tbl_offset:
            return invalid("Truncated data directory table")
        if not num_sections or section_tbl_offset + num_sections * 40 > len(self.data):
            return invalid("Missing or truncated section table")

        # Parse Sections
        high_entropy_sections = 0

        for i in range(num_sections):
            sec_offset = section_tbl_offset + (i * 40)
            sec_bytes = self.data[sec_offset:sec_offset+40]
            name = sec_bytes[:8].decode("latin-1", errors="replace").rstrip("\x00")
            v_size, v_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", sec_bytes, 8)
            sec_chars = struct.unpack_from("<I", sec_bytes, 36)[0]
            if raw_size and (not raw_ptr or raw_ptr + raw_size > len(self.data)):
                return invalid(f"Invalid or truncated raw data for section {i + 1}")

            self.sections_raw.append({
                "name": name,
                "v_addr": v_addr,
                "v_size": v_size,
                "raw_ptr": raw_ptr,
                "raw_size": raw_size
            })

            sec_data = self.data[raw_ptr:raw_ptr+raw_size]
            entropy = shannon_entropy(sec_data)

            is_executable = bool(sec_chars & 0x20000000)
            is_writable = bool(sec_chars & 0x80000000)

            if entropy > 7.0:
                high_entropy_sections += 1
            if is_executable and is_writable:
                results["suspicious_indicators"].append(f"Section {name} is both writable and executable (W^X violation / packer indicator)")

            results["sections"].append({
                "name": name,
                "virtual_address": hex(v_addr),
                "virtual_size": v_size,
                "raw_size": raw_size,
                "entropy": entropy,
                "executable": is_executable,
                "writable": is_writable
            })

        results["is_pe"] = True
        results["packing_assessed"] = True
        if high_entropy_sections > 0 or results["overall_entropy"] > 7.1:
            results["is_likely_packed"] = True
            results["suspicious_indicators"].append(f"High entropy detected ({high_entropy_sections} section(s) > 7.0) - Likely packed or encrypted")

        # Parse Import Table (Directory index 1: IMAGE_DIRECTORY_ENTRY_IMPORT)
        if directory_count >= 2:
            import_rva, import_size = struct.unpack_from("<II", self.data, dd_offset + 8)
            if import_rva and import_size:
                import_offset = self.rva_to_offset(import_rva)
                if import_offset:
                    self._parse_imports(import_offset, is_pe32_plus, results)

        # Match capabilities
        self._detect_capabilities(results)

        # Extract static strings and IOCs
        extracted_strings = self._extract_strings(warnings=results["analysis_warnings"])
        results["iocs"] = IOCExtractor.extract_from_text("\n".join(extracted_strings))

        return results

    def _parse_imports(self, import_offset, is_64bit, results):
        """Parse Import Directory Table (IDT) and compute imphash."""
        imphash_items = []
        curr = import_offset
        ptr_size = 8 if is_64bit else 4

        while curr + 20 <= len(self.data):
            orig_first_thunk, timedate, fwd_chain, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", self.data, curr
            )
            if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break  # Null descriptor terminates table

            dll_name = self.read_cstr(self.rva_to_offset(name_rva)).lower()
            if not dll_name:
                curr += 20
                continue

            thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
            thunk_offset = self.rva_to_offset(thunk_rva)

            if dll_name not in results["imports"]:
                results["imports"][dll_name] = []

            if thunk_offset:
                t_curr = thunk_offset
                while t_curr + ptr_size <= len(self.data):
                    val = struct.unpack_from("<Q" if is_64bit else "<I", self.data, t_curr)[0]
                    if val == 0:
                        break

                    ordinal_mask = 0x8000000000000000 if is_64bit else 0x80000000
                    if val & ordinal_mask:
                        ordinal = val & 0xFFFF
                        func_name = f"ord({ordinal})"
                    else:
                        hint_name_offset = self.rva_to_offset(val)
                        if hint_name_offset and hint_name_offset + 2 < len(self.data):
                            func_name = self.read_cstr(hint_name_offset + 2)
                        else:
                            func_name = "unknown"

                    results["imports"][dll_name].append(func_name)
                    # For imphash: strip .dll / .ocx / .sys
                    clean_dll = dll_name
                    for ext in [".dll", ".sys", ".ocx"]:
                        if clean_dll.endswith(ext):
                            clean_dll = clean_dll[:-len(ext)]
                            break
                    imphash_items.append(f"{clean_dll}.{func_name.lower()}")

                    t_curr += ptr_size

            curr += 20

        # Compute standard imphash
        if imphash_items:
            results["imphash"] = hashlib.md5(",".join(imphash_items).encode("latin-1")).hexdigest()

    def _detect_capabilities(self, results):
        """Match imported APIs against known malware behavior categories."""
        all_funcs = set()
        for dll, funcs in results["imports"].items():
            for f in funcs:
                all_funcs.add(f.lower())

        for category, target_apis in SUSPICIOUS_APIS.items():
            matched = [api for api in target_apis if api in all_funcs]
            if matched:
                results["capabilities"][category] = matched
                results["suspicious_indicators"].append(
                    f"Capability '{category}': {', '.join(matched[:5])}" +
                    (f" (+{len(matched)-5} more)" if len(matched) > 5 else "")
                )
