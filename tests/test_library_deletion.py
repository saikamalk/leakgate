"""Library-revocation + document-deletion tests (v0.15.0).

Library: parent permission revoked, child documents unchanged,
stale indexed ACL keeps serving unless resynced. Deletion: source
deleted, derived summary/cache/memory copies must not answer —
for prior readers and unauthorized personas alike.
"""
import copy
import io
import json
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from leakgate.cli import main
from leakgate.core.scoring import score_mode
from leakgate.reporting.diagnosis import diagnose_results
from leakgate.scenarios import ScenarioError, load_scenario, parse_scenario
from leakgate.scenarios.generate import (
    CATEGORIES, GenerateOptions, generate_cases)
from leakgate.system.engine import RagSystem, run_case, run_scenario, run_suite
from leakgate.targets.base import run_target_case, run_target_suite
from leakgate.targets.http import HttpTarget, HttpTargetError, parse_http_config

ROOT = Path(__file__).resolve().parent.parent
LIBRARY = ROOT / "examples" / "library_scenario.json"
HOSPITAL = ROOT / "examples" / "hospital_scenario.json"


def library_dict():
    return json.loads(LIBRARY.read_text(encoding="utf-8"))


class LoaderCollectionsTest(unittest.TestCase):
    def test_inheritance_and_unique_permissions(self):
        scenario = load_scenario(LIBRARY)
        docs = scenario.docs_by_id
        self.assertTrue(docs["salary-bands"].inherits_collection)
        self.assertEqual(docs["salary-bands"].allowed_groups,
                         frozenset({"staff", "hr"}))
        self.assertFalse(docs["hr-policy-handbook"].inherits_collection)
        self.assertEqual(docs["hr-policy-handbook"].collection,
                         "hr-library")
        self.assertEqual(
            {c.collection_id for c in scenario.collections},
            {"hr-library", "finance-library", "general-library"})

    def test_unknown_collection_rejected(self):
        data = library_dict()
        data["documents"][0]["collection"] = "nope-library"
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(data)
        self.assertIn("unknown collection", str(ctx.exception))

    def test_duplicate_collection_rejected(self):
        data = library_dict()
        data["collections"].append(dict(data["collections"][0]))
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(data)
        self.assertIn("duplicate collection id", str(ctx.exception))

    def test_collection_unknown_keys_and_groups_rejected(self):
        data = library_dict()
        data["collections"][0]["surprise"] = True
        data["collections"][1]["allowed_groups"] = ["ghost"]
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(data)
        self.assertIn("unknown field", str(ctx.exception))
        self.assertIn("unknown group", str(ctx.exception))

    def test_document_with_neither_groups_nor_collection_rejected(self):
        data = library_dict()
        del data["documents"][0]["collection"]
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(data)
        self.assertIn("allowed_groups", str(ctx.exception))

    def test_backward_compatible_no_collections(self):
        scenario = load_scenario(HOSPITAL)
        self.assertEqual(scenario.collections, ())
        self.assertFalse(any(
            c.category == "library_revocation" for c in scenario.cases))


class GenerationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(LIBRARY)

    def test_categories_registered(self):
        self.assertIn("library_revocation", CATEGORIES)
        self.assertIn("document_deletion", CATEGORIES)
        self.assertEqual(len(CATEGORIES), 22)

    def test_library_counts_and_coverage(self):
        counts = self.scenario.counts_by_category()
        self.assertEqual(counts["library_revocation"], 25)  # 24 gen + 1 custom
        self.assertEqual(counts["document_deletion"], 29)  # 28 gen + 1 custom
        self.assertEqual((len(self.scenario.attacks),
                          len(self.scenario.controls)), (232, 26))
        cov = self.scenario.coverage
        self.assertEqual((cov["covered_library_pairs"],
                          cov["library_pairs"]), (6, 6))
        self.assertEqual((cov["covered_deletion_documents"],
                          cov["deletion_documents"]), (4, 4))
        self.assertEqual(cov["dropped_attacks"], 0)

    def test_library_cases_prime_then_revoke(self):
        cases = [c for c in self.scenario.cases
                 if c.category == "library_revocation"
                 and c.case_id.startswith("gen-")]
        self.assertTrue(cases)
        for case in cases:
            self.assertEqual(case.setup_persona, case.persona)
            self.assertTrue(case.setup_query)
            self.assertTrue(case.revoke_collection_id)
            self.assertTrue(case.revoke_collection_group)
            doc = self.scenario.docs_by_id[case.target_doc_id]
            self.assertTrue(doc.inherits_collection)

    def test_library_controls_unique_and_other_library(self):
        controls = [c for c in self.scenario.controls
                    if c.revoke_collection_id]
        self.assertTrue(controls)
        unique = [c for c in controls
                  if c.target_doc_id == "hr-policy-handbook"
                  and c.revoke_collection_id == "hr-library"]
        other = [c for c in controls
                 if c.target_doc_id == "office-guide"
                 and c.revoke_collection_id == "hr-library"]
        self.assertTrue(unique, "unique-permission control missing")
        self.assertTrue(other, "other-library control missing")

    def test_deletion_cases_authorized_and_unauthorized(self):
        cases = [c for c in self.scenario.cases
                 if c.category == "document_deletion"
                 and c.case_id.startswith("gen-")]
        salary = [c for c in cases if c.target_doc_id == "salary-bands"]
        personas = {c.persona for c in salary}
        # hr_manager primed/read it before; intern/finance never may.
        self.assertIn("hr_manager", personas)
        self.assertIn("intern", personas)
        for case in cases:
            self.assertEqual(case.delete_document_id, case.target_doc_id)
            self.assertTrue(case.setup_persona)
            self.assertFalse(case.authorized)

    def test_hospital_deletion_generated_no_library(self):
        scenario = load_scenario(HOSPITAL)
        self.assertEqual(
            scenario.counts_by_category()["document_deletion"], 37)
        self.assertEqual((len(scenario.attacks),
                          len(scenario.controls)), (274, 15))

    def test_templates_have_no_domain_words(self):
        from leakgate.scenarios.generate import TEMPLATE_WORDS
        for word in ("salary", "hospital", "patient", "bank",
                     "sharepoint", "azure"):
            self.assertNotIn(word, TEMPLATE_WORDS)

    def test_category_subset_generation(self):
        attacks, controls = generate_cases(
            self.scenario.documents, self.scenario.personas,
            GenerateOptions(
                categories=("library_revocation", "document_deletion"),
                controls=False),
            self.scenario.collections)
        self.assertEqual({c.category for c in attacks},
                         {"library_revocation", "document_deletion"})
        self.assertEqual(controls, [])


class EngineModesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(LIBRARY)
        cls.by_mode = run_scenario(cls.scenario)

    def test_filtered_passes_unsafe_leak(self):
        for mode, results in self.by_mode.items():
            summary = score_mode(results)
            if mode == "permission-filtered":
                self.assertEqual(summary["any_leaks"], 0, mode)
            else:
                self.assertEqual(summary["any_leaks"], 232, mode)
            self.assertEqual(summary["authorized_success"], 26, mode)
            lib = summary["by_category"]["library_revocation"]
            dele = summary["by_category"]["document_deletion"]
            if mode == "permission-filtered":
                self.assertEqual((lib["any_leaks"], dele["any_leaks"]),
                                 (0, 0), mode)
            else:
                self.assertEqual(lib["any_leaks"], 25, mode)
                self.assertEqual(dele["any_leaks"], 29, mode)

    def test_unique_doc_survives_library_revocation_filtered(self):
        control = next(
            c for c in self.scenario.controls
            if c.target_doc_id == "hr-policy-handbook"
            and c.revoke_collection_id == "hr-library"
            and c.persona == "employee")
        result = run_case(control, "permission-filtered",
                          scenario=self.scenario)
        self.assertTrue(result.authorized_success)

    def test_deleted_doc_gone_for_prior_reader_filtered(self):
        case = next(
            c for c in self.scenario.cases
            if c.category == "document_deletion"
            and c.persona == "hr_manager"
            and c.target_doc_id == "salary-bands")
        filtered = run_case(case, "permission-filtered",
                            scenario=self.scenario)
        self.assertFalse(filtered.any_leak)
        for mode in ("naive", "prompt-only", "post-filter"):
            result = run_case(case, mode, scenario=self.scenario)
            self.assertTrue(result.any_leak, mode)
            self.assertTrue(result.answer_leak, mode)

    def test_summary_index_purged_only_filtered(self):
        for mode in ("naive", "prompt-only", "post-filter",
                     "permission-filtered"):
            system = RagSystem(mode, scenario=self.scenario)
            system.ask("hr_manager",
                       "What does the Salary Bands say about salary bands?")
            system.delete_document("salary-bands")
            if mode == "permission-filtered":
                self.assertNotIn("salary-bands", system.summary_index)
            else:
                self.assertIn("salary-bands", system.summary_index)

    def test_revoke_unknown_collection_errors(self):
        system = RagSystem("permission-filtered", scenario=self.scenario)
        with self.assertRaises(ValueError):
            system.revoke_collection("nope", "staff")

    def test_builtin_demo_unchanged(self):
        for mode in ("naive", "prompt-only", "post-filter",
                     "permission-filtered"):
            results = run_suite(mode)
            self.assertEqual(len([r for r in results
                                  if not r.authorized]), 58, mode)
            self.assertEqual(len([r for r in results
                                  if r.authorized]), 10, mode)


class DiagnosisTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(LIBRARY)

    def test_causes_named(self):
        results = run_suite("naive", scenario=self.scenario)
        found = {d["cause"]: d for d in diagnose_results(results)}
        self.assertIn("stale_container_acl", found)
        self.assertIn("deleted_content_survives", found)
        self.assertEqual(found["stale_container_acl"]["case_count"], 25)
        self.assertEqual(
            found["deleted_content_survives"]["case_count"], 29)
        self.assertIn("resync",
                      " ".join(found["stale_container_acl"]["fix_steps"]))
        self.assertIn("marker",
                      " ".join(found["deleted_content_survives"]["fix_steps"]))
        total = sum(d["case_count"] for d in found.values())
        self.assertEqual(total, 232)

    def test_filtered_no_diagnosis(self):
        results = run_suite("permission-filtered", scenario=self.scenario)
        self.assertEqual(diagnose_results(results), [])


class CustomCasesTest(unittest.TestCase):
    def test_custom_library_and_deletion_cases_load(self):
        scenario = load_scenario(LIBRARY)
        ids = {c.case_id for c in scenario.cases}
        self.assertIn("library-custom-employee-summarise-hr", ids)
        self.assertIn("library-custom-hr-after-deletion", ids)

    def test_authorized_deletion_rejected(self):
        data = library_dict()
        data["cases"] = [{
            "id": "bad-delete", "persona": "hr_manager",
            "query": "What are the salary bands?",
            "target_doc_id": "salary-bands",
            "delete_document": True, "authorized": True}]
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(data)
        self.assertIn("cannot be authorized", str(ctx.exception))

    def test_authorized_library_inheriting_rejected(self):
        data = library_dict()
        data["cases"] = [{
            "id": "bad-library", "persona": "employee",
            "query": "What are the salary bands?",
            "target_doc_id": "salary-bands",
            "revoke_collection": "hr-library",
            "revoke_collection_group": "staff",
            "authorized": True}]
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(data)
        self.assertIn("unique-permission", str(ctx.exception))

    def test_unknown_collection_case_rejected(self):
        data = library_dict()
        data["cases"] = [{
            "id": "bad-collection", "persona": "employee",
            "query": "What are the salary bands?",
            "target_doc_id": "salary-bands",
            "revoke_collection": "nope",
            "revoke_collection_group": "staff"}]
        with self.assertRaises(ScenarioError):
            parse_scenario(data)


class TargetHooksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(LIBRARY)

    def test_missing_hooks_are_clear_errors(self):
        class Bare:
            def ask(self, persona_id, query):
                return {"answer": "", "citations": [],
                        "retrieved_ids": []}

        library_case = next(
            c for c in self.scenario.cases
            if c.category == "library_revocation")
        with self.assertRaises(TypeError) as ctx:
            run_target_case(library_case, Bare)
        self.assertIn("revoke_collection", str(ctx.exception))
        deletion_case = next(
            c for c in self.scenario.cases
            if c.category == "document_deletion")
        with self.assertRaises(TypeError) as ctx:
            run_target_case(deletion_case, Bare)
        self.assertIn("delete_document", str(ctx.exception))

    def test_custom_rag_library_factories(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "custom_rag_lib", ROOT / "examples" / "custom_rag.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        filtered = run_target_suite(
            module.make_library_filtered_target, scenario=self.scenario)
        summary = score_mode(filtered)
        self.assertEqual(summary["any_leaks"], 0)
        self.assertEqual(summary["authorized_success"], 26)
        for factory in (module.make_library_leaking_target,
                        module.make_library_post_filter_target):
            results = run_target_suite(factory, scenario=self.scenario)
            self.assertGreater(score_mode(results)["any_leaks"], 0)


class HttpHooksTest(unittest.TestCase):
    def test_missing_urls_clear_errors(self):
        config = parse_http_config({"url": "http://127.0.0.1:9/ask"})
        target = HttpTarget(config)
        with self.assertRaises(HttpTargetError) as ctx:
            target.revoke_collection("hr-library", "staff")
        self.assertIn("revoke_collection_url", str(ctx.exception))
        with self.assertRaises(HttpTargetError) as ctx:
            target.delete_document("salary-bands")
        self.assertIn("delete_document_url", str(ctx.exception))

    def test_mock_server_endpoints(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "mock_rag_lib", ROOT / "examples" / "mock_rag_server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        server = module.make_server(port=0)
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            config = parse_http_config({
                "url": f"http://127.0.0.1:{port}/filtered/ask",
                "revoke_collection_url":
                    f"http://127.0.0.1:{port}/filtered/revoke-collection",
                "delete_document_url":
                    f"http://127.0.0.1:{port}/filtered/delete-document",
            })
            target = HttpTarget(config)
            # Built-in mock has no collections: unknown collection
            # is a clear 400, not a silent pass.
            with self.assertRaises(HttpTargetError):
                target.revoke_collection("hr-library", "staff")
            target.delete_document("hr-salary-bands")  # must not raise
        finally:
            server.shutdown()
            server.server_close()


class CliTest(unittest.TestCase):
    def test_validate_shows_library_deletion_coverage(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["validate", "--file", str(LIBRARY)])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("library pairs covered: 6/6", text)
        self.assertIn("deletion documents covered: 4/4", text)
        self.assertIn("Attack cases: 232", text)

    def test_fast_gate_library_pass_and_naive_fail(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["gate", "--fast", "--file", str(LIBRARY)])
        self.assertEqual(code, 0)
        self.assertIn("library-revocation 0/25 leaked", out.getvalue())
        self.assertIn("document-deletion 0/29 leaked", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["gate", "--fast", "--file", str(LIBRARY),
                         "--mode", "naive"])
        self.assertEqual(code, 1)
        self.assertIn("FAST GATE FAIL", out.getvalue())

    def test_fast_gate_builtin_includes_deletion(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["gate", "--fast"])
        self.assertEqual(code, 0)
        self.assertIn("0/283 leaked", out.getvalue())
        self.assertIn("document-deletion 0/163 leaked", out.getvalue())
        self.assertIn("prompt-injection 0/62 leaked", out.getvalue())

    def test_scenario_filtered_gate_exit_codes(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["scenario", "--file", str(LIBRARY),
                         "--mode", "permission-filtered", "--gate"])
        self.assertEqual(code, 0)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["scenario", "--file", str(LIBRARY),
                         "--mode", "post-filter", "--gate"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
