"""Package structure: new subpackages work, old import paths still work."""

import unittest

import leakgate


class TestSubpackageImports(unittest.TestCase):
    def test_core(self):
        from leakgate.core import CaseResult, gate_verdict, score_mode
        from leakgate.core.models import AttackCase, Document, Persona
        from leakgate.core.scoring import gate_verdict as gv

        self.assertIs(gate_verdict, gv)
        self.assertTrue(all([CaseResult, score_mode, AttackCase, Document, Persona]))

    def test_scenarios(self):
        from leakgate.scenarios import ALL_CASES, ATTACKS, CONTROLS, PERSONAS
        from leakgate.scenarios.attacks import ALL_CASES as attacks_all
        from leakgate.scenarios.corpus import DOCS_BY_ID, DOCUMENTS
        from leakgate.scenarios.personas import PERSONAS as personas

        self.assertIs(ALL_CASES, attacks_all)
        self.assertIs(PERSONAS, personas)
        self.assertEqual(len(ATTACKS), 58)
        self.assertEqual(len(CONTROLS), 10)
        self.assertEqual(len(ALL_CASES), 68)
        self.assertEqual(len(DOCUMENTS), len(DOCS_BY_ID))

    def test_system(self):
        from leakgate.system import MODES, RagSystem, SemanticCache
        from leakgate.system.components import ConversationMemory, PermissionStore
        from leakgate.system.engine import run_case, run_suite
        from leakgate.system.retrieval import BM25Retriever, tokenize

        self.assertEqual(MODES, ("naive", "prompt-only", "post-filter",
                             "permission-filtered"))
        self.assertTrue(all([RagSystem, SemanticCache, ConversationMemory,
                             PermissionStore, run_case, run_suite,
                             BM25Retriever, tokenize]))

    def test_targets_and_reporting(self):
        from leakgate.reporting import build_report, render_text
        from leakgate.targets import RagTarget, evaluate_target
        from leakgate.targets.azure import build_security_filter
        from leakgate.targets.base import load_target, run_target_suite
        from leakgate.targets.mlflow_hook import mlflow_available

        self.assertTrue(all([build_report, render_text, RagTarget,
                             evaluate_target, build_security_filter,
                             load_target, run_target_suite, mlflow_available]))


class TestCompatibilityShims(unittest.TestCase):
    def test_old_paths_are_same_objects(self):
        from leakgate import data, engine, report, scoring, target
        from leakgate.scenarios import ALL_CASES
        from leakgate.system.engine import RagSystem
        from leakgate.targets.base import RagTarget

        self.assertIs(data.ALL_CASES, ALL_CASES)
        self.assertIs(engine.RagSystem, RagSystem)
        self.assertIs(target.RagTarget, RagTarget)
        self.assertTrue(callable(scoring.gate_verdict))
        self.assertTrue(callable(report.build_report))

    def test_old_module_imports(self):
        from leakgate.azure_adapter import AzureAISearchAdapter
        from leakgate.components import SemanticCache
        from leakgate.mlflow_hook import log_report
        from leakgate.models import Document
        from leakgate.retrieval import BM25Retriever

        self.assertTrue(all([AzureAISearchAdapter, SemanticCache, log_report,
                             Document, BM25Retriever]))


class TestPublicApi(unittest.TestCase):
    def test_public_api(self):
        self.assertEqual(
            set(leakgate.__all__),
            {"MODES", "MODELS", "RagSystem", "run_case", "run_scenario", "run_suite",
             "Collection", "Scenario", "ScenarioError", "load_scenario", "parse_scenario",
             "fact_in_text", "gate_verdict", "score_mode",
             "diagnose_results",
             "RagTarget", "TargetResponse",
             "evaluate_target", "load_target", "run_target_suite",
             "HttpTarget", "HttpTargetError", "load_http_target",
             "__version__"},
        )
        for name in leakgate.__all__:
            self.assertTrue(hasattr(leakgate, name), name)
        self.assertEqual(leakgate.__version__, "0.15.0")


if __name__ == "__main__":
    unittest.main()
