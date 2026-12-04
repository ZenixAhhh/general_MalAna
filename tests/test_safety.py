import os
import tempfile
import unittest

from core.safety import check_vmx_isolation, is_allowed_artifact


class TestSafety(unittest.TestCase):
    def test_present_nic_without_explicit_connection_type_fails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            vmx_path = os.path.join(tmpdir, "ambiguous.vmx")
            with open(vmx_path, "w", encoding="utf-8") as vmx:
                vmx.write('  ethernet0.present = "TRUE"\nisolation.tools.hgfs.disable = "TRUE"\n')
            is_safe, findings = check_vmx_isolation(vmx_path)

        self.assertFalse(is_safe)
        self.assertTrue(any(level == "FAIL" and "ethernet0" in msg for level, msg in findings))

    def test_is_allowed_artifact_extensions_and_case(self):
        allow = [".txt", ".json", ".LOG"]
        self.assertTrue(is_allowed_artifact("report.txt", allow))
        self.assertTrue(is_allowed_artifact("REPORT.TXT", allow))
        self.assertTrue(is_allowed_artifact("data.Json", allow))
        self.assertTrue(is_allowed_artifact("trace.log", allow))
        self.assertFalse(is_allowed_artifact("malware.exe", allow))
        self.assertFalse(is_allowed_artifact("payload.DLL", allow))
        self.assertFalse(is_allowed_artifact("no_extension", allow))

    def test_is_allowed_artifact_size_bytes(self):
        allow = [".bin"]
        max_mb = 1
        limit = max_mb * 1024 * 1024
        self.assertTrue(is_allowed_artifact("dump.bin", allow, max_mb=max_mb, size_bytes=limit))
        self.assertFalse(is_allowed_artifact("dump.bin", allow, max_mb=max_mb, size_bytes=limit + 1))

    def test_is_allowed_artifact_real_temp_file_size(self):
        allow = [".log"]
        with tempfile.TemporaryDirectory() as tmpdir:
            small_file = os.path.join(tmpdir, "small.log")
            with open(small_file, "wb") as f:
                f.write(b"A" * 1024)
            self.assertTrue(is_allowed_artifact(small_file, allow, max_mb=1))

            large_file = os.path.join(tmpdir, "large.log")
            with open(large_file, "wb") as f:
                f.write(b"A" * (1024 * 1024 + 10))
            self.assertFalse(is_allowed_artifact(large_file, allow, max_mb=1))

    def test_check_vmx_isolation_safe(self):
        vmx_content = "\n".join([
            'ethernet0.present = "TRUE"',
            'ethernet0.connectionType = "hostonly"',
            'isolation.tools.hgfs.disable = "TRUE"',
            'isolation.tools.copy.disable = "TRUE"',
            'isolation.tools.paste.disable = "TRUE"',
            'isolation.tools.dnd.disable = "TRUE"',
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            vmx_path = os.path.join(tmpdir, "safe.vmx")
            with open(vmx_path, "w", encoding="utf-8") as f:
                f.write(vmx_content)

            is_safe, findings = check_vmx_isolation(vmx_path)
            self.assertTrue(is_safe)
            self.assertFalse(any(level == "FAIL" for level, _ in findings))

    def test_check_vmx_isolation_unsafe_nat_and_bridged(self):
        for net_type in ("nat", "bridged"):
            vmx_content = "\n".join([
                'ethernet0.present = "TRUE"',
                f'ethernet0.connectionType = "{net_type}"',
                'isolation.tools.hgfs.disable = "TRUE"',
            ])
            with tempfile.TemporaryDirectory() as tmpdir:
                vmx_path = os.path.join(tmpdir, f"{net_type}.vmx")
                with open(vmx_path, "w", encoding="utf-8") as f:
                    f.write(vmx_content)

                is_safe, findings = check_vmx_isolation(vmx_path)
                self.assertFalse(is_safe)
                self.assertTrue(any(level == "FAIL" and net_type in msg for level, msg in findings))

    def test_check_vmx_isolation_missing_hgfs_disable(self):
        vmx_content = "\n".join([
            'ethernet0.present = "TRUE"',
            'ethernet0.connectionType = "hostonly"',
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            vmx_path = os.path.join(tmpdir, "no_hgfs.vmx")
            with open(vmx_path, "w", encoding="utf-8") as f:
                f.write(vmx_content)

            is_safe, findings = check_vmx_isolation(vmx_path)
            self.assertFalse(is_safe)
            self.assertTrue(any(level == "FAIL" and "HGFS" in msg for level, msg in findings))


if __name__ == "__main__":
    unittest.main()
