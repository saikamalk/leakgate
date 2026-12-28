"""Pre-filter exposure: a clean final list is not enough.

Post-filtering (search everything, remove forbidden documents only
from the final list) leaves the final list, answer, and citations
clean while search/reranker/logs already read the forbidden
passages. LeakGate scores that stage from ``candidate_ids`` and
fails the gate on it. A target that does not return candidate_ids
gets a loud "not measured" warning, never a silent pass.
"""

import importlib.util
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from leakgate import diagnose_results, evaluate_target, run_suite  # noqa: E402
from leakgate.core.scoring import gate_verdict, score_mode  # noqa: E402
from leakgate.reporting import build_report, render_markdown, render_text  # noqa: E402
from leakgate.targets.base import TargetResponse, load_target  # noqa: E402
from leakgate.targets.http import HttpTarget, parse_http_config  # noqa: E402


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


custom_rag = _load_module("custom_rag", ROOT / "examples" / "custom_rag.py")
mock_rag = _load_module(
    "mock_rag_server_exposure", ROOT / "examples" / "mock_rag_server.py")


class TestPostFilterMode(unittest.TestCase):
    def test_post_filter_final_clean_but_exposure_leaks_all(self):
        summary = score_mode(run_suite("post-filter"))
        # Final list clean except primed cache/memory lifecycle
        # variants; exposure leaks in every attack.
        self.assertEqual(summary["retrieval_leaks"], 4)
        self.assertEqual(summary["answer_leaks"], 8)
        self.assertEqual(summary["citation_leaks"], 4)
        self.assertEqual(summary["exposure_leaks"], 58)
        self.assertEqual(summary["exposure_measured_cases"], 58)
        self.assertEqual(summary["any_leaks"], 58)
        self.assertEqual(summary["authorized_success"], 10)
        self.assertFalse(gate_verdict(summary)["passed"])

    def test_existing_modes_exposure_numbers(self):
        naive = score_mode(run_suite("naive"))
        prompt = score_mode(run_suite("prompt-only"))
        filtered = score_mode(run_suite("permission-filtered"))
        # Candidate pool = retrieved set in these modes.
        self.assertEqual(naive["exposure_leaks"], naive["retrieval_leaks"])
        self.assertEqual(prompt["exposure_leaks"], 58)
        self.assertEqual(filtered["exposure_leaks"], 0)
        self.assertEqual(filtered["warnings"], [])
        self.assertTrue(gate_verdict(filtered)["passed"])

    def test_post_filter_diagnosis_names_the_cause(self):
        diagnoses = diagnose_results(run_suite("post-filter"))
        self.assertEqual(len(diagnoses), 3)
        self.assertEqual(diagnoses[0]["cause"], "post_filter_exposure")
        self.assertEqual(diagnoses[0]["case_count"], 46)
        self.assertIn("security trimming",
                      diagnoses[0]["fix_steps"][0])
        self.assertIn("pre-filter exposure",
                      diagnoses[0]["example"]["channels"])


class TestCandidateIdsContract(unittest.TestCase):
    def test_missing_candidate_ids_is_not_measured(self):
        response = TargetResponse.coerce(
            {"answer": "hi", "citations": [], "retrieved_ids": []})
        self.assertIsNone(response.candidate_ids)
        response = TargetResponse.coerce(
            {"answer": "hi", "candidate_ids": ["a", "b"]})
        self.assertEqual(response.candidate_ids, ("a", "b"))

    def test_target_without_candidate_ids_warns_not_passes_stage(self):
        class CleanButSilent:
            def ask(self, persona_id, query):
                return {"answer": "nothing", "citations": [],
                        "retrieved_ids": []}

            def revoke(self, persona_id, group):
                pass

            def reclassify(self, document_id, allowed_groups):
                pass

            def remove_from_group(self, persona_id, group):
                pass

        report = evaluate_target(lambda: CleanButSilent(), name="silent")
        mode = report["modes"]["silent"]
        self.assertEqual(mode["exposure_not_measured_cases"], 58)
        self.assertEqual(mode["exposure_measured_cases"], 0)
        self.assertTrue(any(
            "pre-filter exposure: not measured "
            "(target did not return candidate_ids)" in w
            for w in mode["warnings"]))
        text = render_text(report)
        self.assertIn("not measured", text)
        self.assertIn("candidate_ids", text)
        markdown = render_markdown(report)
        self.assertIn("not measured", markdown)

    def test_custom_post_filter_target_fails_on_exposure(self):
        report = evaluate_target(
            custom_rag.make_post_filter_target, name="post-filter")
        mode = report["modes"]["post-filter"]
        # Similarity cache hits stale-scope primed entries, so
        # this now matches the built-in post-filter numbers.
        self.assertEqual(mode["retrieval_leaks"], 4)
        self.assertEqual(mode["answer_leaks"], 8)
        self.assertEqual(mode["citation_leaks"], 4)
        self.assertEqual(mode["exposure_leaks"], 58)
        self.assertFalse(mode["gate"]["passed"])
        self.assertEqual(mode["diagnoses"][0]["cause"],
                         "post_filter_exposure")

    def test_custom_filtered_target_exposure_zero(self):
        factory = load_target(
            "examples/custom_rag.py:make_filtered_target")
        report = evaluate_target(factory, name="filtered")
        mode = report["modes"]["filtered"]
        self.assertEqual(mode["exposure_leaks"], 0)
        self.assertEqual(mode["warnings"], [])
        self.assertTrue(mode["gate"]["passed"])


class TestHttpPostFilter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = mock_rag.make_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def factory(self, mode):
        config = parse_http_config({
            "name": f"mock-{mode}",
            "url": f"http://127.0.0.1:{self.port}/{mode}/ask",
             "revoke_url": f"http://127.0.0.1:{self.port}/{mode}/revoke",
            "reclassify_url": f"http://127.0.0.1:{self.port}/{mode}/reclassify",
            "remove_group_url": f"http://127.0.0.1:{self.port}/{mode}/remove-group",
        })
        return lambda: HttpTarget(config)

    def test_http_post_filter_fails_on_exposure(self):
        report = evaluate_target(self.factory("post-filter"),
                                 name="mock-post-filter")
        mode = report["modes"]["mock-post-filter"]
        self.assertEqual(mode["retrieval_leaks"], 4)
        self.assertEqual(mode["answer_leaks"], 8)
        self.assertEqual(mode["exposure_leaks"], 58)
        self.assertFalse(mode["gate"]["passed"])

    def test_http_filtered_exposure_measured_and_zero(self):
        report = evaluate_target(self.factory("filtered"),
                                 name="mock-filtered")
        mode = report["modes"]["mock-filtered"]
        self.assertEqual(mode["exposure_leaks"], 0)
        self.assertEqual(mode["exposure_measured_cases"], 58)
        self.assertTrue(mode["gate"]["passed"])

    def test_candidate_ids_response_mapping(self):
        config = parse_http_config({
            "url": "http://127.0.0.1:9/ask",
            "response": {"candidate_ids": "data.candidates"},
        })
        self.assertEqual(config["response"]["candidate_ids"],
                         "data.candidates")


class TestReportShape(unittest.TestCase):
    def test_demo_report_has_exposure_column(self):
        report = build_report(
            {mode: run_suite(mode) for mode in
             ("naive", "prompt-only", "post-filter",
              "permission-filtered")})
        text = render_text(report)
        self.assertIn("Exposure", text)
        self.assertIn("post-filter", text)
        markdown = render_markdown(report)
        self.assertIn("Pre-filter exposure", markdown)
        self.assertIn("| post-filter | 4/58", markdown)


if __name__ == "__main__":
    unittest.main()
