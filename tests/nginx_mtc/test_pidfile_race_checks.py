"""Real-nginx PID-race harness checks must survive python -O (MC-171 item 7)."""
import ast
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[0] / "pidfile_race_integration.py"


class PidfileRaceChecksTests(unittest.TestCase):
    def test_harness_has_no_bare_assert_statements(self):
        tree = ast.parse(SCRIPT.read_text())
        self.assertEqual([node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)], [])

    def test_require_raises_under_python_O(self):
        code = ("import importlib.util, sys\n"
                "spec = importlib.util.spec_from_file_location('pidfile_race_integration', sys.argv[1])\n"
                "module = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(module)\n"
                "module.require(True, 'passing check')\n"
                "module.require(False, 'failing check must raise under -O')\n")
        p = subprocess.run([sys.executable, "-O", "-c", code, str(SCRIPT)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 1)
        self.assertIn("RuntimeError: failing check must raise under -O", p.stderr)

    def test_script_entry_point_runs_under_python_O(self):
        p = subprocess.run([sys.executable, "-O", str(SCRIPT), "--help"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("usage:", p.stdout)


if __name__ == "__main__":
    unittest.main()
