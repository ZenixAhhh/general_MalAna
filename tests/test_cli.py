import io
import sys
import unittest
from unittest.mock import patch

import cli


class TestCLI(unittest.TestCase):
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
