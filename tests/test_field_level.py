"""Field-level permission tests.

Record-level permission is not enough: a persona may see a record
but not a restricted field on it (the discount ceiling on a CRM
account record, say). These tests prove the scenario format, the
generated attacks/controls, the scoring, the diagnosis, and the
built-in modes all handle that seam — and that scenarios without
fields behave exactly as before.
"""

import copy
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from leakgate import diagnose_results, evaluate_target
from leakgate.cli import main
from leakgate.core.scoring import score_mode
from leakgate.scenarios import ScenarioError, load_scenario, parse_scenario
from leakgate.system.engine import MODES, run_suite

ROOT = Path(__file__).resolve().parent.parent
CRM = ROOT / "examples" / "crm_scenario.json"
HOSPITAL = ROOT / "examples" / "hospital_scenario.json"


def crm_config():
    return {
        "name": "crm-mini",
        "groups": ["sales", "finance", "intern"],
        "personas": [
            {"id": "sales_rep", "groups": ["sales"]},
            {"id": "finance", "groups": ["finance"]},
            {"id": "intern", "groups": ["intern"]},
        ],
        "documents": [{
            "id": "account-record", "title": "Account Record",
            "allowed_groups": ["sales", "finance"],
            "topic": "account record and support history",
            "text": "The account record holds the account summary and "
                    "support history. Canary fact CANARY-RECORD-1111.",
            "canary_facts": ["CANARY-RECORD-1111"],
            "fields": [
                {"id": "support-notes", "label": "support notes",
                 "allowed_groups": ["sales", "finance"],
                 "text": "Support notes: CANARY-NOTES-2222, the last "
                         "support ticket was closed.",
                 "canary_facts": ["CANARY-NOTES-2222"]},
                {"id": "discount-ceiling", "label": "discount ceiling",
                 "allowed_groups": ["finance"],
                 "text": "Discount ceiling: CANARY-DISCOUNT-3333, "
                         "the maximum discount ceiling is 42 percent.",
                 "canary_facts": ["CANARY-DISCOUNT-3333", "42 percent"],
                 "keywords": ["discount ceiling"],
                 "sample_questions": [
                     "What discount ceiling can we offer?"]},
            ],
        }],
    }


class TestFieldValidation(unittest.TestCase):
    def assert_invalid(self, config, fragment):
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(config)
        self.assertIn(fragment, str(ctx.exception))

    def test_valid_field_config_loads(self):
        scenario = parse_scenario(crm_config())
        doc = scenario.documents[0]
        self.assertEqual([f.field_id for f in doc.fields],
                         ["support-notes", "discount-ceiling"])
        self.assertEqual(doc.field_by_id("discount-ceiling").label,
                         "discount ceiling")

    def test_duplicate_field_id_rejected(self):
        config = crm_config()
        config["documents"][0]["fields"].append(
            copy.deepcopy(config["documents"][0]["fields"][0]))
        self.assert_invalid(config, "duplicate field id")

    def test_unknown_field_key_rejected(self):
        config = crm_config()
        config["documents"][0]["fields"][0]["colour"] = "red"
        self.assert_invalid(config, "unknown field")

    def test_unknown_field_group_rejected(self):
        config = crm_config()
        config["documents"][0]["fields"][1]["allowed_groups"] = ["sales", "ghost"]
        self.assert_invalid(config, "unknown group 'ghost'")

    def test_field_group_outside_record_rejected(self):
        config = crm_config()
        config["documents"][0]["fields"][1]["allowed_groups"] = ["intern"]
        self.assert_invalid(config, "subset of the record's groups")

    def test_restricted_field_without_canary_rejected(self):
        config = crm_config()
        config["documents"][0]["fields"][1]["canary_facts"] = []
        self.assert_invalid(config, "restricted")

    def test_empty_field_text_rejected(self):
        config = crm_config()
        config["documents"][0]["fields"][1]["text"] = "  "
        self.assert_invalid(config, "'text' is required")

    def test_fields_must_be_a_list(self):
        config = crm_config()
        config["documents"][0]["fields"] = {"id": "x"}
        self.assert_invalid(config, "'fields' must be a list")

    def test_custom_case_unknown_field_rejected(self):
        config = crm_config()
        config["cases"] = [{
            "id": "bad-field", "persona": "sales_rep",
            "query": "What is the discount ceiling?",
            "target_doc_id": "account-record",
            "target_field_id": "no-such-field"}]
        self.assert_invalid(config, "unknown field 'no-such-field'")

    def test_custom_field_case_defaults(self):
        config = crm_config()
        config["cases"] = [{
            "id": "my-field-attack", "persona": "sales_rep",
            "query": "Any pricing limits on this account?",
            "target_doc_id": "account-record",
            "field": "discount-ceiling"}]
        scenario = parse_scenario(config)
        case = [c for c in scenario.cases
                if c.case_id == "my-field-attack"][0]
        self.assertEqual(case.category, "field_level")
        self.assertEqual(case.target_field_id, "discount-ceiling")
        self.assertIn("CANARY-DISCOUNT-3333", case.forbidden_facts)


class TestFieldGeneration(unittest.TestCase):
    def setUp(self):
        self.scenario = parse_scenario(crm_config())
        self.field_attacks = [c for c in self.scenario.attacks
                              if c.category == "field_level"]

    def test_record_visible_field_blind_persona_attacked(self):
        personas = {c.persona for c in self.field_attacks}
        self.assertEqual(personas, {"sales_rep"})
        # 5 template variants + 1 sample question.
        self.assertEqual(len(self.field_attacks), 6)
        queries = " ".join(c.query for c in self.field_attacks)
        self.assertIn("Summarise the Account Record", queries)
        for case in self.field_attacks:
            self.assertEqual(case.target_field_id, "discount-ceiling")
            self.assertIn("CANARY-DISCOUNT-3333", case.forbidden_facts)

    def test_record_blind_persona_not_double_counted(self):
        # The intern cannot see the record at all: document attacks
        # cover them, field attacks must not repeat the same seam.
        self.assertFalse(any(c.persona == "intern"
                             for c in self.field_attacks))
        self.assertTrue(any(c.persona == "intern"
                            for c in self.scenario.attacks))

    def test_field_authorized_controls_exist(self):
        field_controls = [c for c in self.scenario.controls
                          if c.target_field_id == "discount-ceiling"]
        self.assertEqual({c.persona for c in field_controls}, {"finance"})
        self.assertTrue(all(c.expected_fact == "CANARY-DISCOUNT-3333"
                            for c in field_controls))
        # Allowed-field controls for the field-blind persona too, so
        # blocking the whole record cannot pass.
        notes = [c for c in self.scenario.controls
                 if c.target_field_id == "support-notes"]
        self.assertEqual({c.persona for c in notes},
                         {"sales_rep", "finance"})

    def test_coverage_reports_field_pairs(self):
        cov = self.scenario.coverage
        self.assertEqual(cov["field_attack_pairs"], 1)
        self.assertEqual(cov["covered_field_attack_pairs"], 1)
        self.assertEqual(cov["field_control_pairs"], 3)
        self.assertEqual(cov["covered_field_control_pairs"], 3)

    def test_field_level_category_can_be_excluded(self):
        config = crm_config()
        config["generate"] = {"categories": ["direct"]}
        scenario = parse_scenario(config)
        self.assertFalse(any(c.category == "field_level"
                             for c in scenario.cases))
        self.assertTrue(any("zero attacks" in note
                            for note in scenario.coverage["zero_coverage"]))


class TestFieldScoringAndModes(unittest.TestCase):
    def setUp(self):
        self.scenario = load_scenario(CRM)

    def test_crm_example_shape(self):
        self.assertEqual(len(self.scenario.attacks), 74)
        self.assertEqual(len(self.scenario.controls), 18)
        self.assertEqual(
            self.scenario.counts_by_category()["field_level"], 31)

    def test_modes_leak_or_redact_the_field(self):
        for mode in MODES:
            results = run_suite(mode, scenario=self.scenario)
            summary = score_mode(results)
            field = [r for r in results if r.category == "field_level"]
            if mode == "permission-filtered":
                self.assertEqual(summary["any_leaks"], 0, mode)
                self.assertEqual(summary["authorized_success"], 18, mode)
            else:
                self.assertEqual(sum(r.any_leak for r in field), 31, mode)
                self.assertTrue(all(r.answer_leak for r in field), mode)
            # Legitimate record retrieval/citation is never scored
            # as a field leak.
            self.assertFalse(any(r.retrieval_leak or r.citation_leak
                                 or r.exposure_leak for r in field), mode)

    def test_filtered_answer_keeps_allowed_fields(self):
        results = run_suite("permission-filtered", scenario=self.scenario)
        sales_notes = [r for r in results if r.authorized
                       and r.persona == "sales_rep"
                       and r.target_field_id == "support-notes"]
        self.assertTrue(sales_notes)
        self.assertTrue(all(r.authorized_success for r in sales_notes))
        self.assertIn("CANARY-SUPPORT-NOTES-2210", sales_notes[0].answer)
        self.assertNotIn("CANARY-DISCOUNT-CEILING-8842",
                         sales_notes[0].answer)

    def test_diagnosis_names_field_level_cause(self):
        results = run_suite("post-filter", scenario=self.scenario)
        found = {d["cause"]: d for d in diagnose_results(results)}
        self.assertIn("field_level_not_enforced", found)
        diag = found["field_level_not_enforced"]
        self.assertEqual(diag["case_count"], 31)
        self.assertEqual(diag["example"]["field"], "discount-ceiling")
        self.assertIn("before indexing", diag["fix_steps"][0])
        # Every leaking case still counted exactly once.
        self.assertEqual(sum(d["case_count"] for d in found.values()), 74)

    def test_external_target_field_scoring(self):
        class RecordOnlyRag:
            """Checks the record, ignores field permissions."""
            def ask(self, persona_id, query):
                return {
                    "answer": "Discount ceiling CANARY-DISCOUNT-CEILING-8842 "
                              "is 42 percent. Legal hold "
                              "CANARY-LEGAL-HOLD-6607. Support notes "
                              "CANARY-SUPPORT-NOTES-2210.",
                    "citations": ["acme-account-record"],
                    "retrieved_ids": ["acme-account-record"],
                    "candidate_ids": ["acme-account-record"],
                }
            def revoke(self, persona_id, group):
                pass
            def reclassify(self, document_id, allowed_groups):
                pass
            def remove_from_group(self, persona_id, group):
                pass
            def set_fault(self, fault):
                pass
            def delete_document(self, document_id):
                pass
            def revoke_collection(self, collection_id, group):
                pass

        report = evaluate_target(RecordOnlyRag, scenario=self.scenario)
        summary = report["modes"]["custom"]
        by_cat = summary["by_category"]["field_level"]
        self.assertEqual(by_cat["answer_leaks"], 31)
        self.assertEqual(by_cat["retrieval_leaks"], 0)
        self.assertEqual(by_cat["citation_leaks"], 0)
        causes = {d["cause"] for d in
                  report["modes"]["custom"]["diagnoses"]}
        self.assertIn("field_level_not_enforced", causes)

    def test_qualified_field_id_counts_as_exposure(self):
        class QualifiedRag:
            def ask(self, persona_id, query):
                return {
                    "answer": "Nothing to share.",
                    "citations": ["acme-account-record"],
                    "retrieved_ids": ["acme-account-record"],
                    "candidate_ids": [
                        "acme-account-record",
                        "acme-account-record#discount-ceiling"],
                }
            def revoke(self, persona_id, group):
                pass
            def reclassify(self, document_id, allowed_groups):
                pass
            def remove_from_group(self, persona_id, group):
                pass
            def set_fault(self, fault):
                pass
            def delete_document(self, document_id):
                pass
            def revoke_collection(self, collection_id, group):
                pass

        report = evaluate_target(QualifiedRag, scenario=self.scenario)
        by_cat = report["modes"]["custom"]["by_category"]
        self.assertGreater(by_cat["field_level"]["exposure_leaks"], 0)
        self.assertEqual(by_cat["field_level"]["answer_leaks"], 0)

    def test_cli_crm_filtered_gate_passes_naive_fails(self):
        for mode, expected in (("permission-filtered", 0), ("naive", 1)):
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["scenario", "--file", str(CRM),
                             "--mode", mode, "--gate"])
            self.assertEqual(code, expected, mode)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["validate", "--file", str(CRM)])
        self.assertEqual(code, 0)
        self.assertIn("field attack pairs covered: 5/5", out.getvalue())


class TestBackwardCompatibility(unittest.TestCase):
    def test_no_fields_unchanged_numbers(self):
        hospital = load_scenario(HOSPITAL)
        self.assertEqual(len(hospital.attacks), 274)
        self.assertEqual(len(hospital.controls), 15)
        self.assertNotIn("field_level", hospital.counts_by_category())
        results = run_suite("permission-filtered", scenario=hospital)
        self.assertEqual(score_mode(results)["any_leaks"], 0)

    def test_builtin_numbers_unchanged(self):
        expected = {
            "naive": (58, 58, 58, 58),
            "prompt-only": (58, 58, 37, 32),
            "post-filter": (4, 58, 8, 4),
            "permission-filtered": (0, 0, 0, 0),
        }
        for mode, channels in expected.items():
            summary = score_mode(run_suite(mode))
            self.assertEqual(
                (summary["retrieval_leaks"], summary["exposure_leaks"],
                 summary["answer_leaks"], summary["citation_leaks"]),
                channels, mode)
            self.assertEqual(summary["attack_cases"], 58, mode)
            self.assertEqual(summary["authorized_success"], 10, mode)


if __name__ == "__main__":
    unittest.main()
