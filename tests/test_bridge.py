import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from core.bridge import AgentPipelineBridge


class TestAgentPipelineBridge(unittest.TestCase):
    def test_detonate_uses_abspath_when_guest_sample_false(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            host_dir = os.path.join(tmpdir, "host")
            os.makedirs(host_dir, exist_ok=True)
            with open(os.path.join(host_dir, "mal.py"), "w", encoding="utf-8") as f:
                f.write("# stub\n")

            bridge = AgentPipelineBridge({"agent_pipeline_dir": tmpdir})
            rel_sample = os.path.join("samples", "test_sample.exe")
            expected_abs = os.path.abspath(rel_sample)

            with patch("core.bridge.subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="detonated", stderr=""
                )
                ok, out = bridge.detonate(rel_sample, guest_sample=False)

            self.assertTrue(ok)
            self.assertIn("detonated", out)
            mock_run.assert_called_once()
            cmd = mock_run.call_args[0][0]
            self.assertIn(expected_abs, cmd)
            self.assertNotIn("--guest-sample", cmd)

    def test_detonate_preserves_guest_sample_path_when_true(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            host_dir = os.path.join(tmpdir, "host")
            os.makedirs(host_dir, exist_ok=True)
            with open(os.path.join(host_dir, "mal.py"), "w", encoding="utf-8") as f:
                f.write("# stub\n")

            bridge = AgentPipelineBridge({"agent_pipeline_dir": tmpdir})
            guest_path = r"C:\Users\analyst\Desktop\sample.exe"

            with patch("core.bridge.subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="ok", stderr=""
                )
                ok, _ = bridge.detonate(guest_path, guest_sample=True)

            self.assertTrue(ok)
            cmd = mock_run.call_args[0][0]
            idx = cmd.index("--guest-sample")
            self.assertEqual(cmd[idx + 1], guest_path)


if __name__ == "__main__":
    unittest.main()
