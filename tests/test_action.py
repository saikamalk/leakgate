import os, subprocess, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def run_action(env):
    e = dict(os.environ, LEAKGATE_CMD="python3 -m leakgate", **env)
    return subprocess.run(["bash", "scripts/run-action.sh"], cwd=ROOT, env=e,
                          capture_output=True, text=True, timeout=120)
class TestAction(unittest.TestCase):
    def test_action_yml_inputs(self):
        text = open(os.path.join(ROOT, "action.yml")).read()
        for needle in ["using: composite", "scenario:", "mode:", "target:",
                       "http-config:", "python-version:", "run-action.sh"]:
            self.assertIn(needle, text)
    def test_filtered_passes_and_writes_summary(self):
        with tempfile.TemporaryDirectory() as d:
            summary = os.path.join(d, "summary.md")
            r = run_action({"INPUT_MODE": "permission-filtered",
                            "GITHUB_STEP_SUMMARY": summary})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("LeakGate", open(summary).read())
    def test_naive_fails(self):
        r = run_action({"INPUT_MODE": "naive"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAILED", r.stdout + r.stderr)
if __name__ == "__main__":
    unittest.main()
