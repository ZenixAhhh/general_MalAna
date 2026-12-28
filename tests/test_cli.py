import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import cli


class TestCLI(unittest.TestCase):
    def test_scan_json_stdout_with_and_without_report(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "sample.txt"
            sample.write_text("plain text", encoding="utf-8")
            config = Path(tmpdir) / "invalid.json"
            config.write_text("{", encoding="utf-8")
            report = Path(tmpdir) / "report.md"
            for options in ([], ["--report", str(report)]):
                with self.subTest(options=options):
                    result = subprocess.run(
                        [sys.executable, "-B", cli.__file__, "scan", str(sample), "--json", *options],
                        env=dict(os.environ, MAL_CONFIG=str(config)),
                        capture_output=True, text=True, check=True,
                    )
                    self.assertFalse(json.loads(result.stdout)["packing_assessed"])
                    self.assertIn("failed to parse config", result.stderr)
                    self.assertIn("Analyzing", result.stderr)
                    if options:
                        self.assertIn("Saved Markdown report", result.stderr)
                        self.assertIn("Packing not assessed", report.read_text(encoding="utf-8"))

    def test_vm_without_subcommand_exits_1_and_prints_help(self):
        stdout = io.StringIO()
        with patch.object(sys, "argv", ["cli.py", "vm"]), \
             patch("cli.load_config", return_value={}), \
             patch("sys.stdout", stdout):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()

        self.assertEqual(ctx.exception.code, 1)
        output = stdout.getvalue()
        self.assertIn("usage:", output.lower())
        self.assertIn("snapshots", output.lower())

    def test_bridge_without_subcommand_exits_1_and_prints_help(self):
        stdout = io.StringIO()
        with patch.object(sys, "argv", ["cli.py", "bridge"]), \
             patch("cli.load_config", return_value={}), \
             patch("sys.stdout", stdout):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()

        self.assertEqual(ctx.exception.code, 1)
        output = stdout.getvalue()
        self.assertIn("usage:", output.lower())
        self.assertIn("detonate", output.lower())


if __name__ == "__main__":
    unittest.main()
