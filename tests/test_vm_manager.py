import os
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from core.vm_manager import VMManager


class TestVMManager(unittest.TestCase):
    def setUp(self):
        self.vmm = VMManager({
            "vmrun": "vmrun.exe",
            "default_vmx": "vms/win10/win10.vmx",
            "default_snapshot": "CleanBase",
        })

    @patch("core.vm_manager.subprocess.run")
    def test_resolve_snapshot_modes(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Total snapshots: 3\nCleanBase\nAnalysis_v1\nAnalysis_v2\n",
            stderr="",
        )

        # latest / newest / None
        for req in ("latest", "newest", None):
            chosen, _ = self.vmm.resolve_snapshot(req)
            self.assertEqual(chosen, "Analysis_v2")

        # numeric index
        self.assertEqual(self.vmm.resolve_snapshot("0")[0], "CleanBase")
        self.assertEqual(self.vmm.resolve_snapshot("1")[0], "Analysis_v1")
        self.assertEqual(self.vmm.resolve_snapshot("2")[0], "Analysis_v2")

        # exact match
        self.assertEqual(self.vmm.resolve_snapshot("CleanBase")[0], "CleanBase")

        # substring / regex match
        self.assertEqual(self.vmm.resolve_snapshot("v1")[0], "Analysis_v1")
        self.assertEqual(self.vmm.resolve_snapshot("analysis")[0], "Analysis_v2")

        # non-existent
        self.assertIsNone(self.vmm.resolve_snapshot("does_not_exist")[0])

    @patch("core.vm_manager.subprocess.run")
    def test_is_running_normalizes_relative_vmx_path(self, mock_run):
        rel_vmx = os.path.join("vms", "win10", "win10.vmx")
        abs_vmx = os.path.abspath(rel_vmx)
        mock_run.return_value = subprocess.CompletedProcess(
            args=["vmrun.exe", "-T", "ws", "list"],
            returncode=0,
            stdout=f"Total running VMs: 1\n{abs_vmx}\n",
            stderr="",
        )

        self.assertTrue(self.vmm.is_running(rel_vmx))

    @patch("core.vm_manager.subprocess.run")
    def test_is_running_false_when_not_listed(self, mock_run):
        mock_run.return_value = subprocess.CompletedProcess(
            args=["vmrun.exe", "-T", "ws", "list"],
            returncode=0,
            stdout="Total running VMs: 0\n",
            stderr="",
        )

        self.assertFalse(self.vmm.is_running(os.path.join("vms", "win10", "win10.vmx")))


if __name__ == "__main__":
    unittest.main()
