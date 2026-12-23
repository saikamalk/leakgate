import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from leakgate.cli import main


def run_cli(argv):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(argv)
    return code, buffer.getvalue()


class TestCli(unittest.TestCase):
    def test_demo_exits_zero_and_shows_all_modes(self):
        code, out = run_cli(["demo"])
        self.assertEqual(code, 0)
        for mode in ("naive", "prompt-only", "post-filter",
                     "permission-filtered"):
            self.assertIn(mode, out)

    def test_gate_passes_permission_filtered(self):
        code, out = run_cli(["run", "--mode", "permission-filtered", "--gate"])
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)

    def test_gate_fails_naive_with_nonzero_exit(self):
        code, out = run_cli(["run", "--mode", "naive", "--gate"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)

    def test_gate_fails_prompt_only_with_nonzero_exit(self):
        code, _ = run_cli(["run", "--mode", "prompt-only", "--gate"])
        self.assertEqual(code, 1)

    def test_json_format_is_parseable(self):
        code, out = run_cli(["run", "--mode", "all", "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(
            report["modes"]["permission-filtered"]["any_leaks"], 0)
        self.assertEqual(report["modes"]["naive"]["any_leaks"], 46)

    def test_markdown_output_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, _ = run_cli(
                ["run", "--mode", "all", "--format", "markdown",
                 "--output", str(target)])
            self.assertEqual(code, 0)
            text = target.read_text(encoding="utf-8")
            self.assertIn("| permission-filtered | 0/46", text)
            self.assertIn("| naive | 46/46", text)


if __name__ == "__main__":
    unittest.main()
