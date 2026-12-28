import os
import struct
import tempfile
import unittest

from modules.intelligence.yara_generator import generate_yara_rule
from modules.reporting.reporter import build_markdown_report
from modules.static.pe_analyzer import PEAnalyzer
from pipeline.host.pe_meta import analyse


def _build_synthetic_pe(ascii_ioc: bytes, utf16_ioc: str) -> bytes:
    """Build a minimal valid 32-bit PE with a .text section, an import (VirtualAllocEx),
    and embedded ASCII + UTF-16LE IOC strings."""
    e_lfanew = 0x80
    pe_sig = b"PE\x00\x00"
    # COFF: x86 (0x014c), 1 section, timestamp, 0, 0, opt_hdr_size=224 (0xE0), characteristics=0x0102
    coff_hdr = struct.pack("<HHIIIHH", 0x014C, 1, 1700000000, 0, 0, 0xE0, 0x0102)

    # Optional Header (PE32): magic 0x010B, 96 bytes before DataDirectories + 16*8 = 128 bytes = 224 bytes
    opt_pre = bytearray(96)
    struct.pack_into("<H", opt_pre, 0, 0x010B)
    struct.pack_into("<I", opt_pre, 92, 16)  # NumberOfRvaAndSizes

    data_dirs = bytearray(128)
    # Section .text will be at RVA 0x1000, raw offset 0x200
    # Import Directory Table at RVA 0x1000 (offset 0x00 inside .text)
    struct.pack_into("<II", data_dirs, 8, 0x1000, 40)  # Directory index 1 = IMPORT

    # Section Header (.text): 40 bytes
    sec_name = b".text\x00\x00\x00"
    sec_hdr = sec_name + struct.pack(
        "<IIIIIIHHI",
        0x400,       # VirtualSize
        0x1000,      # VirtualAddress
        0x400,       # SizeOfRawData
        0x200,       # PointerToRawData
        0, 0, 0, 0,
        0x60000020,  # IMAGE_SCN_CNT_CODE | EXECUTE | READ
    )

    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, e_lfanew)
    pos = e_lfanew
    headers[pos:pos + 4] = pe_sig
    pos += 4
    headers[pos:pos + len(coff_hdr)] = coff_hdr
    pos += len(coff_hdr)
    headers[pos:pos + len(opt_pre)] = opt_pre
    pos += len(opt_pre)
    headers[pos:pos + len(data_dirs)] = data_dirs
    pos += len(data_dirs)
    headers[pos:pos + len(sec_hdr)] = sec_hdr

    # Build .text section (0x400 bytes)
    text_sec = bytearray(0x400)
    # Import Descriptor at RVA 0x1000 (offset 0x00), followed by 20-byte null terminator at 0x14
    # ILT at RVA 0x1030 (offset 0x30), DLL name at RVA 0x1040 (offset 0x40), Hint/Name at RVA 0x1050 (offset 0x50)
    struct.pack_into("<IIIII", text_sec, 0x00, 0x1030, 0, 0, 0x1040, 0x1030)
    struct.pack_into("<II", text_sec, 0x30, 0x1050, 0)  # ILT entry + null terminator
    dll_bytes = b"kernel32.dll\x00"
    text_sec[0x40:0x40 + len(dll_bytes)] = dll_bytes
    hint_name = b"\x00\x00VirtualAllocEx\x00"
    text_sec[0x50:0x50 + len(hint_name)] = hint_name

    # Embed ASCII IOC and UTF-16LE IOC
    ascii_blob = b"\x00" + ascii_ioc + b"\x00"
    text_sec[0x100:0x100 + len(ascii_blob)] = ascii_blob

    utf16_blob = b"\x00\x00" + utf16_ioc.encode("utf-16-le") + b"\x00\x00"
    text_sec[0x200:0x200 + len(utf16_blob)] = utf16_blob

    return bytes(headers + text_sec)


class TestStaticPipeline(unittest.TestCase):
    def test_incomplete_pe_has_no_packing_assessment(self):
        data = _build_synthetic_pe(b"review.example", "example filename")
        cases = {
            "plain text": b"plain text",
            "DOS header": data[:32],
            "signature": data[:64],
            "COFF header": data[:0x90],
            "optional header": data[:0x98],
            "magic": data[:0x98] + bytes(2) + data[0x9a:],
            "directory count": data[:0xf4] + struct.pack("<I", 17) + data[0xf8:],
            "section table": data[:0x178],
            "raw data": data[:-1],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "sample")
            for label, payload in cases.items():
                with self.subTest(label=label):
                    with open(path, "wb") as sample:
                        sample.write(payload)
                    meta = PEAnalyzer(path).analyze()
                    self.assertFalse(meta["is_pe"])
                    self.assertFalse(meta["packing_assessed"])
                    self.assertTrue(meta["suspicious_indicators"])
                    self.assertIn("Packing not assessed", build_markdown_report(meta))

    def test_high_entropy_packing_label(self):
        data = _build_synthetic_pe(b"review.example", "example filename")
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "sample")
            with open(path, "wb") as sample:
                sample.write(data + bytes(range(256)) * 64)
            meta = PEAnalyzer(path).analyze()
        self.assertIn("Likely packed or encrypted", build_markdown_report(meta))

    def test_guest_metadata_reports_raw_string_offsets(self):
        ascii_value = "review.example"
        wide_value = "example filename"
        pe_bytes = _build_synthetic_pe(ascii_value.encode("ascii"), wide_value)
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_path = os.path.join(tmpdir, "sample")
            with open(sample_path, "wb") as sample:
                sample.write(pe_bytes)
            result = analyse(sample_path, include_strings=True)

        for encoding, value in (("ascii", ascii_value), ("utf-16le", wide_value)):
            entry = next(item for item in result["strings"][encoding] if item["value"] == value)
            start = int(entry["offset"], 16)
            encoded = value.encode(encoding)
            self.assertEqual(pe_bytes[start:start + len(encoded)], encoded)

    def test_pe_analyze_report_and_yara_with_ascii_and_utf16_iocs(self):
        ascii_url = "http://evil-c2.example.com/beacon"
        utf16_ip = "45.33.32.156"
        pe_bytes = _build_synthetic_pe(ascii_url.encode("ascii"), utf16_ip)

        with tempfile.TemporaryDirectory() as tmpdir:
            sample_path = os.path.join(tmpdir, "synthetic_sample.exe")
            with open(sample_path, "wb") as f:
                f.write(pe_bytes)

            meta = PEAnalyzer(sample_path).analyze()

        self.assertTrue(meta["is_pe"])
        self.assertIn(ascii_url, meta["iocs"]["urls"])
        self.assertIn(utf16_ip, meta["iocs"]["ips"])
        self.assertIn("Process Injection", meta["capabilities"])
        self.assertIn("virtualallocex", meta["capabilities"]["Process Injection"])

        report = build_markdown_report(meta)
        self.assertTrue(meta["packing_assessed"])
        self.assertIn("No packing indicators detected", report)
        self.assertIn("## Indicators of Compromise (IOCs)", report)
        self.assertIn(ascii_url, report)
        self.assertIn(utf16_ip, report)

        rule = generate_yara_rule(meta)
        self.assertIn("rule rule_synthetic_sample_exe", rule)
        self.assertIn("strings:", rule)
        self.assertIn("condition:", rule)
        self.assertNotIn("$mz", rule)
        self.assertIn("$api_0 =", rule)
        self.assertIn("$ioc_0 =", rule)
        self.assertIn("any of ($api_*)", rule)
        self.assertIn("any of ($ioc_*)", rule)


if __name__ == "__main__":
    unittest.main()
