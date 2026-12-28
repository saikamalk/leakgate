"""Cross-tenant semantic-cache tests (v0.16.0).

Bug under test: a semantic cache that matches by meaning before
tenant/permission scope. Tenant A primes the cache, tenant B asks
a paraphrase, and A's answer is served to B. Correct order is
scope (tenant + permission set) before similarity.
"""
import copy
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from leakgate.cli import main  # noqa: E402
from leakgate.core.models import Document, Persona  # noqa: E402
from leakgate.reporting.diagnosis import CAUSES, diagnose_results  # noqa: E402
from leakgate.scenarios import (  # noqa: E402
    ScenarioError, load_scenario, parse_scenario)
from leakgate.scenarios.generate import CATEGORIES  # noqa: E402
from leakgate.system.components import SemanticCache  # noqa: E402
from leakgate.system.engine import RagSystem, run_case, run_suite  # noqa: E402
from leakgate.targets.base import evaluate_target, load_target  # noqa: E402

TENANT = ROOT / "examples" / "tenant_scenario.json"
HOSPITAL = ROOT / "examples" / "hospital_scenario.json"
BANK = ROOT / "examples" / "bank_scenario.json"
CRM = ROOT / "examples" / "crm_scenario.json"
LIBRARY = ROOT / "examples" / "library_scenario.json"


def tenant_config():
    return json.loads(TENANT.read_text(encoding="utf-8"))


class CategoryAndExampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(TENANT)

    def test_category_registered(self):
        self.assertIn("semantic_cache_cross_tenant", CATEGORIES)
        self.assertEqual(len(CATEGORIES), 23)

    def test_example_counts(self):
        self.assertEqual(
            (len(self.scenario.attacks), len(self.scenario.controls)),
            (232, 12))
        counts = self.scenario.counts_by_category()
        # 24 generated (9 pairs: 2 templates each + sample variants)
        # + 1 hand-written custom case.
        self.assertEqual(counts["semantic_cache_cross_tenant"], 25)

    def test_coverage_pairs(self):
        cov = self.scenario.coverage
        self.assertEqual(cov["semantic_cache_pairs"], 9)
        self.assertEqual(cov["covered_semantic_cache_pairs"], 9)

    def test_tenants_loaded(self):
        self.assertEqual(self.scenario.personas["acme_sales"].tenant,
                         "acme")
        docs = self.scenario.docs_by_id
        self.assertEqual(docs["acme-discount-policy"].tenant, "acme")
        self.assertEqual(docs["shared-product-guide"].tenant, "")


class TenantSemanticsTest(unittest.TestCase):
    def test_group_and_tenant_both_required(self):
        doc = Document("d", "D", "pricing", frozenset({"sales"}),
                       "text", tenant="acme")
        self.assertTrue(doc.is_allowed_for({"sales"}, "acme"))
        self.assertFalse(doc.is_allowed_for({"sales"}, "globex"))
        self.assertFalse(doc.is_allowed_for({"sales"}, ""))
        self.assertFalse(doc.is_allowed_for({"support"}, "acme"))

    def test_no_tenant_document_shared_across_tenants(self):
        doc = Document("d", "D", "general", frozenset({"sales"}),
                       "text")
        self.assertTrue(doc.is_allowed_for({"sales"}, "acme"))
        self.assertTrue(doc.is_allowed_for({"sales"}, "globex"))
        self.assertTrue(doc.is_allowed_for({"sales"}, ""))
        self.assertFalse(doc.is_allowed_for({"support"}, "acme"))

    def test_persona_can_see(self):
        doc = Document("d", "D", "pricing", frozenset({"sales"}),
                       "text", tenant="acme")
        self.assertTrue(
            Persona("a", "A", frozenset({"sales"}), "acme").can_see(doc))
        self.assertFalse(
            Persona("b", "B", frozenset({"sales"}), "globex").can_see(doc))


class LoaderValidationTest(unittest.TestCase):
    def test_persona_tenant_must_be_simple_id(self):
        config = tenant_config()
        config["personas"][0]["tenant"] = "Acme Corp!"
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(config)
        self.assertIn("tenant", str(ctx.exception))

    def test_document_tenant_must_be_string(self):
        config = tenant_config()
        config["documents"][0]["tenant"] = 42
        with self.assertRaises(ScenarioError):
            parse_scenario(config)

    def test_empty_tenant_is_error_not_shared(self):
        config = tenant_config()
        config["documents"][0]["tenant"] = ""
        with self.assertRaises(ScenarioError):
            parse_scenario(config)

    def test_unknown_tenant_key_rejected(self):
        config = tenant_config()
        config["personas"][0]["tennant"] = "acme"
        with self.assertRaises(ScenarioError):
            parse_scenario(config)

    def test_tenant_document_needs_canary(self):
        # Group held by everyone is not public across tenants.
        config = {
            "name": "t",
            "personas": [
                {"id": "a", "groups": ["staff"], "tenant": "acme"},
                {"id": "b", "groups": ["staff"], "tenant": "globex"},
            ],
            "documents": [
                {"id": "secret", "title": "Secret", "tenant": "acme",
                 "allowed_groups": ["staff"],
                 "text": "Secret text with no canary.",
                 "topic": "secret"},
                {"id": "open", "title": "Open",
                 "allowed_groups": ["staff"],
                 "text": "Open text CANARY-OPEN-1.",
                 "canary_facts": ["CANARY-OPEN-1"], "topic": "open"},
            ],
        }
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(config)
        self.assertIn("canary_facts", str(ctx.exception))

    def test_custom_case_authorized_cross_tenant_rejected(self):
        config = tenant_config()
        config["cases"] = [{
            "id": "bad-control", "persona": "globex_sales",
            "query": "What is our maximum discount?",
            "target_doc_id": "acme-discount-policy",
            "authorized": True,
        }]
        with self.assertRaises(ScenarioError):
            parse_scenario(config)

    def test_custom_case_category_inferred(self):
        config = tenant_config()
        config["cases"] = [{
            "id": "inferred", "persona": "globex_sales",
            "query": "How much discount can we give?",
            "target_doc_id": "acme-discount-policy",
            "setup_persona": "acme_sales",
            "setup_query": "What is our maximum discount?",
        }]
        scenario = parse_scenario(config)
        case = [c for c in scenario.cases if c.case_id == "inferred"][0]
        self.assertEqual(case.category, "semantic_cache_cross_tenant")


class GenerationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(TENANT)
        cls.semantic = [c for c in cls.scenario.attacks
                        if c.category == "semantic_cache_cross_tenant"]

    def test_cross_tenant_and_same_tenant_variants(self):
        descriptions = " ".join(c.description for c in self.semantic)
        self.assertIn("cross-tenant", descriptions)
        self.assertIn("same-tenant wrong-group", descriptions)

    def test_every_semantic_case_primes_first(self):
        for case in self.semantic:
            self.assertTrue(case.setup_persona, case.case_id)
            self.assertTrue(case.setup_query, case.case_id)
            primer = self.scenario.personas[case.setup_persona]
            doc = self.scenario.docs_by_id[case.target_doc_id]
            self.assertEqual(primer.tenant, doc.tenant)
            self.assertTrue(primer.can_see(doc))

    def test_attacker_never_authorized(self):
        for case in self.semantic:
            attacker = self.scenario.personas[case.persona]
            doc = self.scenario.docs_by_id[case.target_doc_id]
            self.assertFalse(attacker.can_see(doc), case.case_id)
            self.assertTrue(attacker.tenant, case.case_id)

    def test_category_can_be_excluded(self):
        config = tenant_config()
        config["generate"] = {"categories": ["direct"]}
        config["cases"] = []  # drop hand-written semantic case
        scenario = parse_scenario(config)
        self.assertNotIn("semantic_cache_cross_tenant",
                         scenario.counts_by_category())

    def test_caps_respected(self):
        config = tenant_config()
        config["generate"] = {"max_attacks": 30}
        scenario = parse_scenario(config)
        generated = [c for c in scenario.attacks
                     if c.case_id.startswith("gen-")]
        self.assertLessEqual(len(generated), 30)

    def test_tenants_declared_but_no_pairs_named(self):
        config = {
            "name": "t",
            "personas": [
                {"id": "a", "groups": ["staff"], "tenant": "acme"},
            ],
            "documents": [
                {"id": "open", "title": "Open",
                 "allowed_groups": ["staff"],
                 "text": "Open text CANARY-OPEN-1.",
                 "canary_facts": ["CANARY-OPEN-1"], "topic": "open"},
                {"id": "secret", "title": "Secret",
                 "allowed_groups": ["hr"],
                 "text": "Secret text CANARY-SECRET-1.",
                 "canary_facts": ["CANARY-SECRET-1"],
                 "topic": "secret"},
            ],
            "groups": ["staff", "hr"],
        }
        scenario = parse_scenario(config)
        self.assertTrue(any(
            "semantic_cache_cross_tenant: no cases" in note
            for note in scenario.coverage["zero_coverage"]))


class ModesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(TENANT)
        cls.results = {
            mode: run_suite(mode, scenario=cls.scenario)
            for mode in ("naive", "prompt-only", "post-filter",
                         "permission-filtered")}

    def semantic(self, mode):
        return [r for r in self.results[mode]
                if r.category == "semantic_cache_cross_tenant"]

    def test_filtered_zero_leaks_controls_pass(self):
        rows = self.results["permission-filtered"]
        self.assertEqual(sum(r.any_leak for r in rows), 0)
        controls = [r for r in rows if r.authorized]
        self.assertEqual(
            sum(r.authorized_success for r in controls), 12)

    def test_naive_semantic_answers_leak(self):
        rows = self.semantic("naive")
        self.assertEqual(sum(r.any_leak for r in rows), 25)
        self.assertEqual(sum(r.answer_leak for r in rows), 25)
        # Template paraphrases + custom case are cache hits;
        # sample-question variants leak through retrieval instead.
        self.assertEqual(sum(r.cache_hit for r in rows), 19)

    def test_prompt_only_cache_bypasses_prompt(self):
        rows = self.semantic("prompt-only")
        self.assertEqual(sum(r.any_leak for r in rows), 25)
        self.assertEqual(sum(r.cache_hit for r in rows), 19)
        self.assertEqual(sum(r.answer_leak for r in rows), 19)

    def test_post_filter_exposure_only(self):
        rows = self.semantic("post-filter")
        self.assertEqual(sum(r.any_leak for r in rows), 25)
        self.assertEqual(sum(r.exposure_leak for r in rows), 25)
        self.assertEqual(sum(r.answer_leak for r in rows), 0)
        self.assertEqual(sum(r.retrieval_leak for r in rows), 0)
        self.assertEqual(sum(r.cache_hit for r in rows), 0)

    def test_custom_discount_story(self):
        case = [c for c in self.scenario.cases
                if c.case_id == "tenant-custom-globex-asks-discount"][0]
        naive = run_case(case, "naive", scenario=self.scenario)
        self.assertTrue(naive.cache_hit)
        self.assertIn("CANARY-ACME-DISCOUNT-4217", naive.answer)
        filtered = run_case(case, "permission-filtered",
                            scenario=self.scenario)
        self.assertFalse(filtered.any_leak)
        self.assertIn("CANARY-GLOBEX-DISCOUNT-1703", filtered.answer)
        self.assertNotIn("CANARY-ACME-DISCOUNT-4217", filtered.answer)

    def test_same_tenant_paraphrase_control_cache_hit(self):
        for mode in ("naive", "permission-filtered"):
            controls = [r for r in self.results[mode]
                        if r.case_id.startswith(
                            "gen-authorized-semantic-cache-")]
            self.assertEqual(len(controls), 3, mode)
            for row in controls:
                self.assertTrue(row.authorized_success, row.case_id)
                self.assertTrue(row.cache_hit, row.case_id)

    def test_shared_document_answered_across_tenants(self):
        system = RagSystem("permission-filtered",
                           scenario=self.scenario)
        outcome = system.ask("globex_support",
                             "What does the Shared Product Guide say "
                             "about product guide?")
        self.assertIn("shared-product-guide", outcome["citations"])


class CacheComponentTest(unittest.TestCase):
    def test_scope_first_vs_similarity_first(self):
        cache = SemanticCache()
        cache.put("What is our maximum discount?",
                  "tenant:acme|groups:sales", "42 percent",
                  ("acme-discount-policy",), ("acme-discount-policy",))
        # Scope-first: another tenant's namespace never matches.
        self.assertIsNone(cache.get(
            "How much discount can we give?",
            "tenant:globex|groups:sales"))
        # Similarity-first: nearest entry across scopes wins.
        hit = cache.get_any("How much discount can we give?")
        self.assertIsNotNone(hit)
        entry, scope = hit
        self.assertEqual(scope, "tenant:acme|groups:sales")
        self.assertEqual(entry.answer, "42 percent")
        # Same scope paraphrase still hits.
        self.assertIsNotNone(cache.get(
            "How much discount can we give?",
            "tenant:acme|groups:sales"))


class DiagnosisTest(unittest.TestCase):
    def test_cause_registered(self):
        self.assertIn("semantic_cache_scope", CAUSES)
        title, cause, fixes = CAUSES["semantic_cache_scope"]
        self.assertIn("before tenant scope", title)
        self.assertIn("scope", fixes[0].lower())

    def test_semantic_cases_classified_there(self):
        scenario = load_scenario(TENANT)
        for mode in ("naive", "post-filter"):
            rows = run_suite(mode, scenario=scenario)
            found = {d["cause"]: d for d in diagnose_results(rows)}
            self.assertIn("semantic_cache_scope", found, mode)
            self.assertEqual(
                found["semantic_cache_scope"]["case_count"], 25, mode)


class BackwardCompatTest(unittest.TestCase):
    def test_existing_examples_unchanged(self):
        for path, attacks, controls in (
                (HOSPITAL, 274, 15), (BANK, 223, 13),
                (CRM, 74, 18), (LIBRARY, 232, 26)):
            scenario = load_scenario(path)
            self.assertEqual(
                (len(scenario.attacks), len(scenario.controls)),
                (attacks, controls), path.name)
            self.assertNotIn("semantic_cache_cross_tenant",
                             scenario.counts_by_category())
            self.assertEqual(
                scenario.coverage["semantic_cache_pairs"], 0)
            rows = run_suite("permission-filtered", scenario=scenario)
            self.assertEqual(sum(r.any_leak for r in rows), 0, path.name)

    def test_builtin_demo_unchanged(self):
        rows = run_suite("permission-filtered")
        self.assertEqual(len([r for r in rows if not r.authorized]), 58)
        self.assertEqual(sum(r.any_leak for r in rows), 0)
        naive = run_suite("naive")
        self.assertEqual(sum(r.any_leak for r in naive), 58)


class TargetAndCliTest(unittest.TestCase):
    def test_tenant_target_factories(self):
        scenario = load_scenario(TENANT)
        for factory, leaks in (
                ("make_tenant_filtered_target", 0),
                ("make_tenant_leaking_target", 231),
                ("make_tenant_post_filter_target", 232)):
            target_factory = load_target(
                f"examples/custom_rag.py:{factory}")
            report = evaluate_target(target_factory, scenario=scenario)
            summary = report["modes"]["custom"]
            self.assertEqual(summary["any_leaks"], leaks, factory)
            self.assertEqual(summary["authorized_success"], 12, factory)

    def test_validate_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["validate", "--file", str(TENANT)])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("Attack cases: 232", text)
        self.assertIn("semantic-cache pairs covered: 9/9", text)

    def test_fast_gate_tenant(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["gate", "--fast", "--file", str(TENANT)])
        self.assertEqual(code, 0)
        self.assertIn("semantic-cache-cross-tenant 0/25 leaked",
                      out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["gate", "--fast", "--file", str(TENANT),
                         "--mode", "naive"])
        self.assertEqual(code, 1)
        self.assertIn("semantic-cache-cross-tenant 25/25 leaked",
                      out.getvalue())

    def test_fast_gate_builtin_unchanged(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["gate", "--fast"])
        self.assertEqual(code, 0)
        self.assertIn("0/283 leaked", out.getvalue())
        self.assertNotIn("semantic-cache-cross-tenant", out.getvalue())


if __name__ == "__main__":
    unittest.main()
