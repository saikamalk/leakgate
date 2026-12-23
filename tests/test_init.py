import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from leakgate.cli import main
from leakgate.scenarios import load_scenario
from leakgate.scenarios.starter import (
    default_scenario,
    make_canary,
    plant_canary,
    scenario_from_folder,
)


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    stdin = io.StringIO(stdin_text or "")
    with mock.patch("sys.stdin", stdin), \
            redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestAutoCanary(unittest.TestCase):
    def test_canary_is_stable_and_planted(self):
        self.assertEqual(make_canary("secret-file"),
                         make_canary("secret-file"))
        self.assertRegex(make_canary("secret-file"),
                         r"^CANARY-SECRET-FILE-\d{4}$")
        doc = plant_canary({"id": "payroll", "text": "Payroll totals."})
        self.assertEqual(len(doc["canary_facts"]), 1)
        self.assertIn(doc["canary_facts"][0], doc["text"])

    def test_existing_canary_is_kept_and_planted(self):
        doc = plant_canary({"id": "x", "text": "Hello.",
                            "canary_facts": ["my fake secret"]})
        self.assertEqual(doc["canary_facts"], ["my fake secret"])
        self.assertIn("my fake secret", doc["text"])


class TestInitDefault(unittest.TestCase):
    def test_default_init_validates_and_passes_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "my_scenario.json"
            code, out, _ = run_cli(["init", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(path.is_file())
            # Next steps printed exactly, in order.
            self.assertIn(f"validate --file {path}", out)
            self.assertIn(f"validate --file {path} --preview", out)
            self.assertIn(f"scenario --file {path} "
                          "--mode permission-filtered --gate", out)
            scenario = load_scenario(path)  # zero errors
            self.assertEqual(set(scenario.personas),
                             {"admin", "staff", "guest"})
            self.assertEqual(len(scenario.documents), 3)
            for doc in scenario.documents:
                self.assertTrue(doc.canary_facts)
                for fact in doc.canary_facts:
                    self.assertIn(fact, doc.text)
            code, out, _ = run_cli(
                ["scenario", "--file", str(path),
                 "--mode", "permission-filtered", "--gate"])
            self.assertEqual(code, 0)
            self.assertIn("PASS", out)

    def test_default_scenario_dict_is_valid(self):
        from leakgate.scenarios import parse_scenario
        scenario = parse_scenario(default_scenario())
        self.assertGreater(len(scenario.attacks), 0)
        self.assertGreater(len(scenario.controls), 0)

    def test_overwrite_refused_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            self.assertEqual(run_cli(["init", str(path)])[0], 0)
            original = path.read_text(encoding="utf-8")
            code, _, err = run_cli(["init", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("--force", err)
            self.assertEqual(path.read_text(encoding="utf-8"), original)
            code, _, _ = run_cli(["init", str(path), "--force"])
            self.assertEqual(code, 0)


class TestInitInteractive(unittest.TestCase):
    def test_interactive_defaults_via_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wizard.json"
            code, out, _ = run_cli(
                ["init", "--interactive", str(path)],
                stdin_text="\n" * 12)
            self.assertEqual(code, 0)
            scenario = load_scenario(path)
            self.assertEqual(len(scenario.personas), 3)
            self.assertGreater(len(scenario.attacks), 0)

    def test_interactive_custom_answers_and_secret(self):
        answers = "\n".join([
            "school", "teacher, student, admin",
            "teacher", "student", "admin",
            "Notices, Marks Register",
            "teacher, student, admin", "teacher, admin",
            "topper scored 98", ""]) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "school.json"
            code, _, _ = run_cli(
                ["init", "--interactive", str(path)], stdin_text=answers)
            self.assertEqual(code, 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["name"], "school")
            marks = data["documents"][1]
            self.assertEqual(marks["canary_facts"], ["topper scored 98"])
            self.assertIn("topper scored 98", marks["text"])
            code, out, _ = run_cli(
                ["scenario", "--file", str(path),
                 "--mode", "permission-filtered", "--gate"])
            self.assertEqual(code, 0)
            self.assertIn("PASS", out)


class TestInitFromFolder(unittest.TestCase):
    def test_from_folder_builds_documents_with_canaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp) / "docs"
            docs.mkdir()
            (docs / "salary-bands.md").write_text(
                "# Salary Bands\nSalary bands for each level.\n",
                encoding="utf-8")
            (docs / "office.txt").write_text(
                "Office opens at 9am. Holidays are listed here.\n",
                encoding="utf-8")
            (docs / "ignore.pdf").write_text("nope", encoding="utf-8")
            path = Path(tmp) / "from_docs.json"
            code, out, _ = run_cli(
                ["init", str(path), "--from-folder", str(docs)])
            self.assertEqual(code, 0)
            scenario = load_scenario(path)
            self.assertEqual(len(scenario.documents), 2)
            titles = {d.title for d in scenario.documents}
            self.assertIn("Salary Bands", titles)  # from heading
            for doc in scenario.documents:
                self.assertEqual(doc.allowed_groups, frozenset({"staff"}))
                self.assertIn(doc.canary_facts[0], doc.text)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("TODO", data["description"])
            code, out, _ = run_cli(
                ["scenario", "--file", str(path),
                 "--mode", "permission-filtered", "--gate"])
            self.assertEqual(code, 0)
            self.assertIn("PASS", out)

    def test_from_empty_folder_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                scenario_from_folder(tmp)
            code, _, err = run_cli(
                ["init", str(Path(tmp) / "x.json"),
                 "--from-folder", tmp])
            self.assertEqual(code, 2)
            self.assertIn("no .txt or .md files", err)


class TestInitWithTarget(unittest.TestCase):
    def test_with_target_writes_runnable_skeleton(self):
        with tempfile.TemporaryDirectory() as tmp:
            scenario_path = Path(tmp) / "s.json"
            target_path = Path(tmp) / "my_rag.py"
            code, out, _ = run_cli(
                ["init", str(scenario_path),
                 "--with-target", str(target_path)])
            self.assertEqual(code, 0)
            self.assertIn("TODO", target_path.read_text(encoding="utf-8"))
            self.assertIn(f"target --target {target_path}:make_target",
                          out)
            namespace = {}
            exec(compile(target_path.read_text(encoding="utf-8"),
                         str(target_path), "exec"), namespace)
            target = namespace["make_target"]()
            self.assertEqual(
                set(target.ask("guest", "hi")),
                {"answer", "citations", "retrieved_ids"})
            self.assertIsNone(target.revoke("guest", "staff"))
            # Refusing to overwrite the target must not rewrite either.
            code, _, err = run_cli(
                ["init", str(scenario_path),
                 "--with-target", str(target_path)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
