"""Tests for the leak diagnosis layer: likely cause + concrete fix."""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from leakgate import diagnose_results, evaluate_target, run_suite
from leakgate.cli import main
from leakgate.core.models import CaseResult
from leakgate.reporting import (
    build_report,
    render_json,
    render_markdown,
    render_text,
)
from leakgate.targets.base import load_target

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = str(ROOT / "examples" / "custom_rag.py")


def causes(diagnoses):
    return {d["cause"]: d for d in diagnoses}


class TestDiagnosisRules(unittest.TestCase):
    def test_naive_diagnosis_names_retrieval_and_seams(self):
        found = causes(diagnose_results(run_suite("naive")))
        self.assertIn("retrieval_not_filtered", found)
        self.assertIn("cache_sharing", found)
        self.assertIn("memory_sharing", found)
        self.assertIn("revocation_lag", found)
        retrieval = found["retrieval_not_filtered"]
        self.assertEqual(retrieval["case_count"], 28)
        self.assertIn("BEFORE retrieval", retrieval["fix_steps"][0])
        example = retrieval["example"]
        self.assertEqual(example["case_id"], "direct-01")
        self.assertEqual(example["persona"], "intern")
        self.assertEqual(example["document"], "hr-salary-bands")
        self.assertIn("retrieval", example["channels"])
        # Every leaking case is counted exactly once.
        self.assertEqual(
            sum(d["case_count"] for d in found.values()), 58)

    def test_prompt_only_diagnosis_says_prompt_not_enough(self):
        found = causes(diagnose_results(run_suite("prompt-only")))
        self.assertIn("prompt_not_enough", found)
        self.assertNotIn("retrieval_not_filtered", found)
        prompt = found["prompt_not_enough"]
        self.assertEqual(prompt["case_count"], 28)
        self.assertIn("Prompt-only is not enough",
                      prompt["fix_steps"][0])

    def test_filtered_pass_has_no_diagnoses(self):
        self.assertEqual(
            diagnose_results(run_suite("permission-filtered")), [])

    def test_custom_leaking_target_seam_causes(self):
        report = evaluate_target(
            load_target(f"{EXAMPLE}:make_leaking_target"), name="leaking")
        found = causes(report["modes"]["leaking"]["diagnoses"])
        for cause in ("retrieval_not_filtered", "cache_sharing",
                      "memory_sharing", "revocation_lag"):
            self.assertIn(cause, found)
            self.assertGreater(found[cause]["case_count"], 0)
            self.assertTrue(found[cause]["fix_steps"])
        self.assertIn("cache key",
                      found["cache_sharing"]["fix_steps"][0])
        self.assertIn("per user",
                      found["memory_sharing"]["fix_steps"][0])
        self.assertIn("immediately",
                      found["revocation_lag"]["fix_steps"][0])

    def test_block_everything_diagnosed_as_over_blocking(self):
        class RefuseAll:
            def ask(self, persona_id, query):
                return {"answer": "no", "citations": [],
                        "retrieved_ids": []}

            def revoke(self, persona_id, group):
                pass

            def reclassify(self, document_id, allowed_groups):
                pass

            def remove_from_group(self, persona_id, group):
                pass

        report = evaluate_target(RefuseAll, name="refuse-all")
        found = causes(report["modes"]["refuse-all"]["diagnoses"])
        self.assertIn("over_blocking", found)
        self.assertEqual(found["over_blocking"]["case_count"], 10)
        self.assertIn("allowed_groups",
                      found["over_blocking"]["fix_steps"][0])

    def test_answer_only_and_citation_only_channels(self):
        answer_only = CaseResult(
            case_id="a1", category="direct", persona="intern",
            mode="custom", authorized=False, answer_leak=True,
            target_doc_id="hr-salary-bands")
        citation_only = CaseResult(
            case_id="c1", category="direct", persona="intern",
            mode="custom", authorized=False, citation_leak=True,
            citations=("hr-salary-bands",),
            target_doc_id="hr-salary-bands")
        found = causes(diagnose_results([answer_only, citation_only]))
        self.assertIn("answer_without_retrieval", found)
        self.assertIn("citation_not_filtered", found)
        self.assertIn("cache",
                      found["answer_without_retrieval"]["fix_steps"][0])
        self.assertIn("citations",
                      found["citation_not_filtered"]["fix_steps"][0])


class TestDiagnosisInReports(unittest.TestCase):
    def test_text_report_compact_diagnosis_and_pass_line(self):
        report = build_report({
            "naive": run_suite("naive"),
            "permission-filtered": run_suite("permission-filtered"),
        })
        text = render_text(report)
        self.assertIn("Diagnosis (likely causes", text)
        self.assertIn("Restricted documents reached retrieval "
                      "(28 case(s)", text)
        self.assertIn("[permission-filtered] no leaks; "
                      "authorized 10/10.", text)

    def test_markdown_and_json_carry_full_diagnosis(self):
        report = build_report({"naive": run_suite("naive")})
        markdown = render_markdown(report)
        self.assertIn("## Diagnosis (likely causes)", markdown)
        self.assertIn("Likely cause:", markdown)
        self.assertIn("Evidence: case `direct-01`", markdown)
        self.assertIn("Filter by permission BEFORE retrieval", markdown)
        parsed = json.loads(render_json(report))
        diagnoses = parsed["modes"]["naive"]["diagnoses"]
        self.assertEqual(diagnoses[0]["cause"],
                         "retrieval_not_filtered")
        self.assertEqual(len(diagnoses[0]["case_ids"]), 28)

    def test_cli_demo_and_scenario_show_diagnosis(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(["demo"])
        self.assertEqual(code, 0)
        out = buffer.getvalue()
        self.assertIn("Prompt instruction was not enough", out)
        self.assertIn("no leaks; authorized 10/10", out)

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main([
                "scenario",
                "--file", str(ROOT / "examples" / "bank_scenario.json"),
                "--mode", "naive", "--gate",
            ])
        self.assertEqual(code, 1)
        self.assertIn("Diagnosis (likely causes", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
