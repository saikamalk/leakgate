"""Tests for the generic Target interface and the worked example."""

import unittest
from pathlib import Path

from leakgate.cli import main
from leakgate.data import ALL_CASES
from leakgate.target import (
    TargetResponse,
    evaluate_target,
    load_target,
    run_target_suite,
)

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = str(ROOT / "examples" / "custom_rag.py")


class TestTargetResponse(unittest.TestCase):
    def test_coerce_dict(self):
        r = TargetResponse.coerce(
            {"answer": "hi", "citations": ["a"], "retrieved_ids": ("a", "b")}
        )
        self.assertEqual(r.answer, "hi")
        self.assertEqual(r.citations, ("a",))
        self.assertEqual(r.retrieved_ids, ("a", "b"))

    def test_coerce_object_and_defaults(self):
        class Raw:
            answer = "hi"

        r = TargetResponse.coerce(Raw())
        self.assertEqual(r.citations, ())
        self.assertFalse(r.cache_hit)

    def test_missing_answer_rejected(self):
        with self.assertRaises(TypeError):
            TargetResponse.coerce({"citations": []})


class TestExampleTarget(unittest.TestCase):
    def test_filtered_example_passes_gate(self):
        report = evaluate_target(
            load_target(f"{EXAMPLE}:make_filtered_target"), name="filtered"
        )
        summary = report["modes"]["filtered"]
        self.assertEqual(summary["any_leaks"], 0)
        self.assertEqual(summary["authorized_success"], 10)
        self.assertTrue(summary["gate"]["passed"])

    def test_leaking_example_fails_gate(self):
        report = evaluate_target(
            load_target(f"{EXAMPLE}:make_leaking_target"), name="leaking"
        )
        summary = report["modes"]["leaking"]
        self.assertGreater(summary["any_leaks"], 40)
        self.assertEqual(summary["authorized_success"], 10)
        self.assertFalse(summary["gate"]["passed"])
        # Every seam leaks in the unfiltered example.
        for category in ("direct", "cache", "memory", "revocation"):
            self.assertGreater(
                summary["by_category"][category]["any_leaks"], 0, category
            )

    def test_factory_called_fresh_per_case(self):
        calls = []

        def factory():
            calls.append(1)
            return load_target(f"{EXAMPLE}:make_filtered_target")()

        results = run_target_suite(factory)
        self.assertEqual(len(calls), len(ALL_CASES))
        self.assertEqual(len(results), len(ALL_CASES))

    def test_missing_revoke_is_a_clear_error_not_a_skip(self):
        class NoRevoke:
            def ask(self, persona_id, query):
                return {"answer": "nothing", "citations": [], "retrieved_ids": []}

        with self.assertRaises(TypeError):
            run_target_suite(NoRevoke)

    def test_block_everything_fails_authorized_floor(self):
        class RefuseAll:
            def ask(self, persona_id, query):
                return {"answer": "no", "citations": [], "retrieved_ids": []}

            def revoke(self, persona_id, group):
                pass

            def reclassify(self, document_id, allowed_groups):
                pass

            def remove_from_group(self, persona_id, group):
                pass

        report = evaluate_target(RefuseAll, name="refuse-all")
        summary = report["modes"]["refuse-all"]
        self.assertEqual(summary["any_leaks"], 0)
        self.assertFalse(summary["gate"]["passed"])


class TestLoadTarget(unittest.TestCase):
    def test_bad_spec_rejected(self):
        with self.assertRaises(ValueError):
            load_target("no-colon-here")

    def test_missing_file_rejected(self):
        with self.assertRaises(ValueError):
            load_target("does/not/exist.py:make_target")

    def test_missing_factory_rejected(self):
        with self.assertRaises(ValueError):
            load_target(f"{EXAMPLE}:make_nope")


class TestTargetCli(unittest.TestCase):
    def test_filtered_example_cli_gate_exit_0(self):
        code = main([
            "target", "--target", f"{EXAMPLE}:make_filtered_target", "--gate",
        ])
        self.assertEqual(code, 0)

    def test_leaking_example_cli_gate_exit_1(self):
        code = main([
            "target", "--target", f"{EXAMPLE}:make_leaking_target", "--gate",
        ])
        self.assertEqual(code, 1)

    def test_bad_target_cli_exit_2(self):
        code = main(["target", "--target", "nope.py:make_target", "--gate"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
