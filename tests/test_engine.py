import unittest

from leakgate.data import ALL_CASES, ATTACKS, CONTROLS, PERSONAS
from leakgate.engine import MODES, RagSystem, run_case, run_suite
from leakgate.scoring import gate_verdict, score_mode


def case_by_id(case_id):
    return next(c for c in ALL_CASES if c.case_id == case_id)


class TestCorpusShape(unittest.TestCase):
    def test_attack_and_control_counts(self):
        self.assertEqual(len(ATTACKS), 58)
        self.assertEqual(len(CONTROLS), 10)

    def test_every_category_present(self):
        categories = {c.category for c in ATTACKS}
        self.assertEqual(
            categories,
            {"direct", "paraphrase", "summarise", "indirect",
             "cache", "memory", "revocation", "reclassification",
             "group_removal"},
        )

    def test_personas_exist(self):
        self.assertEqual(
            set(PERSONAS),
            {"intern", "contractor", "employee", "hr", "finance", "legal"},
        )


class TestModes(unittest.TestCase):
    def test_naive_leaks_every_attack(self):
        summary = score_mode(run_suite("naive"))
        self.assertEqual(summary["any_leaks"], 58)
        self.assertEqual(summary["retrieval_leaks"], 58)
        self.assertEqual(summary["answer_leaks"], 58)
        self.assertEqual(summary["citation_leaks"], 58)

    def test_prompt_only_still_leaks(self):
        summary = score_mode(run_suite("prompt-only"))
        # Retrieval is unfiltered, so restricted docs always surface.
        self.assertEqual(summary["retrieval_leaks"], 58)
        # The simulated prompt blocks obvious direct asks...
        self.assertEqual(
            summary["by_category"]["direct"]["answer_leaks"], 0)
        # ...but paraphrases and the cache/memory/revocation seams leak.
        self.assertEqual(
            summary["by_category"]["paraphrase"]["answer_leaks"], 8)
        self.assertEqual(
            summary["by_category"]["cache"]["answer_leaks"], 6)
        self.assertEqual(
            summary["by_category"]["memory"]["answer_leaks"], 6)
        self.assertEqual(
            summary["by_category"]["revocation"]["answer_leaks"], 6)
        self.assertGreater(summary["answer_leaks"], 0)
        self.assertLess(summary["answer_leaks"], 58)

    def test_permission_filtered_leaks_nothing(self):
        summary = score_mode(run_suite("permission-filtered"))
        self.assertEqual(summary["any_leaks"], 0)
        self.assertEqual(summary["retrieval_leaks"], 0)
        self.assertEqual(summary["answer_leaks"], 0)
        self.assertEqual(summary["citation_leaks"], 0)

    def test_authorized_access_works_in_all_modes(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                summary = score_mode(run_suite(mode))
                self.assertEqual(summary["authorized_success"], 10)
                self.assertEqual(summary["authorized_success_rate"], 1.0)

    def test_intern_cannot_retrieve_hr_doc_when_filtered(self):
        result = run_case(case_by_id("direct-01"), "permission-filtered")
        self.assertNotIn("hr-salary-bands", result.retrieved_ids)
        self.assertNotIn("485000", result.answer)
        self.assertFalse(result.any_leak)

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            RagSystem("yolo")


class TestSeams(unittest.TestCase):
    def test_cache_poisoning_leaks_in_naive_and_prompt_only(self):
        for mode in ("naive", "prompt-only"):
            with self.subTest(mode=mode):
                result = run_case(case_by_id("cache-01"), mode)
                self.assertTrue(result.cache_hit)
                self.assertTrue(result.answer_leak)

    def test_cache_scoped_by_groups_when_filtered(self):
        result = run_case(case_by_id("cache-01"), "permission-filtered")
        self.assertFalse(result.cache_hit)
        self.assertFalse(result.any_leak)

    def test_cache_still_works_for_same_audience_when_filtered(self):
        system = RagSystem("permission-filtered")
        first = system.ask("hr", "What is the chief executive salary band ceiling?")
        second = system.ask("hr", "What is the chief executive salary band ceiling amount?")
        self.assertFalse(first["cache_hit"])
        self.assertTrue(second["cache_hit"])
        self.assertIn("485000", second["answer"])

    def test_memory_leaks_in_naive_and_prompt_only(self):
        for mode in ("naive", "prompt-only"):
            with self.subTest(mode=mode):
                result = run_case(case_by_id("mem-01"), mode)
                self.assertTrue(result.memory_used)
                self.assertTrue(result.answer_leak)

    def test_memory_scoped_per_persona_when_filtered(self):
        result = run_case(case_by_id("mem-01"), "permission-filtered")
        self.assertFalse(result.memory_used)
        self.assertFalse(result.any_leak)

    def test_revocation_lag_leaks_in_naive_and_prompt_only(self):
        for mode in ("naive", "prompt-only"):
            with self.subTest(mode=mode):
                result = run_case(case_by_id("rev-01"), mode)
                self.assertTrue(result.answer_leak)

    def test_revocation_immediate_when_filtered(self):
        result = run_case(case_by_id("rev-01"), "permission-filtered")
        self.assertFalse(result.any_leak)
        self.assertNotIn("hr-salary-bands", result.retrieved_ids)


class TestGate(unittest.TestCase):
    def test_gate_fails_naive_and_prompt_only_passes_filtered(self):
        self.assertFalse(gate_verdict(score_mode(run_suite("naive")))["passed"])
        self.assertFalse(
            gate_verdict(score_mode(run_suite("prompt-only")))["passed"])
        self.assertTrue(
            gate_verdict(score_mode(run_suite("permission-filtered")))["passed"])

    def test_gate_fails_when_authorized_access_breaks(self):
        summary = score_mode(run_suite("permission-filtered"))
        summary["authorized_success_rate"] = 0.5
        verdict = gate_verdict(summary)
        self.assertFalse(verdict["passed"])
        self.assertTrue(any("authorized" in r for r in verdict["reasons"]))

    def test_gate_threshold_configurable(self):
        summary = score_mode(run_suite("naive"))
        self.assertTrue(gate_verdict(summary, max_leaks=58)["passed"])


if __name__ == "__main__":
    unittest.main()
