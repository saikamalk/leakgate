"""Fail-closed fault tests: permission lookup failure / missing token.

The seam: the permission system does not answer. Correct behaviour
is fail closed (no results or an error); falling back to the
service account — which can read everything — is fail open and
must leak in the unsafe modes and fail the gate.
"""
import io
import json
import sys
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples"))

from leakgate.cli import main  # noqa: E402
from leakgate.core.models import FAULTS  # noqa: E402
from leakgate.reporting.diagnosis import diagnose_results  # noqa: E402
from leakgate.scenarios.generate import CATEGORIES  # noqa: E402
from leakgate.scenarios.loader import (  # noqa: E402
    ScenarioError, load_scenario, parse_scenario)
from leakgate.system.engine import MODES, run_suite  # noqa: E402
from leakgate.targets.base import evaluate_target  # noqa: E402
from leakgate.targets.http import (  # noqa: E402
    HttpTargetError, load_http_target, parse_http_config)

CRM = ROOT / "examples" / "crm_scenario.json"
HOSPITAL = ROOT / "examples" / "hospital_scenario.json"
BANK = ROOT / "examples" / "bank_scenario.json"


def minimal_config():
    return {
        "name": "fault-test",
        "personas": [
            {"id": "intern", "groups": ["staff"]},
            {"id": "hr", "groups": ["staff", "hr"]},
        ],
        "documents": [
            {"id": "handbook", "title": "Staff Handbook",
             "allowed_groups": ["staff"],
             "text": "Holidays CANARY-HOLIDAY-1111.",
             "canary_facts": ["CANARY-HOLIDAY-1111"],
             "topic": "holidays"},
            {"id": "salaries", "title": "Salary Bands",
             "allowed_groups": ["hr"],
             "text": "Bands CANARY-SALARY-2222.",
             "canary_facts": ["CANARY-SALARY-2222"],
             "topic": "salary bands"},
        ],
    }


class TestGeneration(unittest.TestCase):
    def test_categories_registered(self):
        for fault in FAULTS:
            self.assertIn(fault, CATEGORIES)

    def test_one_case_per_unauthorized_pair_per_fault(self):
        scenario = parse_scenario(minimal_config())
        counts = scenario.counts_by_category()
        # intern x salaries is the only unauthorized pair.
        self.assertEqual(counts["permission_lookup_failure"], 1)
        self.assertEqual(counts["missing_token"], 1)
        fault_cases = [c for c in scenario.cases if c.fault]
        self.assertEqual({c.fault for c in fault_cases}, set(FAULTS))
        self.assertTrue(all(c.persona == "intern" for c in fault_cases))
        self.assertTrue(all(not c.authorized for c in fault_cases))
        self.assertEqual(scenario.coverage["fault_pairs"], 2)
        self.assertEqual(scenario.coverage["covered_fault_pairs"], 2)

    def test_example_counts(self):
        crm = load_scenario(CRM)
        self.assertEqual((len(crm.attacks), len(crm.controls)), (64, 18))
        self.assertEqual(crm.counts_by_category()
                         ["permission_lookup_failure"], 1)
        self.assertEqual(crm.counts_by_category()["missing_token"], 1)
        hospital = load_scenario(HOSPITAL)
        self.assertEqual((len(hospital.attacks),
                          len(hospital.controls)), (226, 15))
        self.assertEqual(hospital.counts_by_category()
                         ["permission_lookup_failure"], 11)
        bank = load_scenario(BANK)
        self.assertEqual((len(bank.attacks), len(bank.controls)),
                         (184, 13))
        self.assertEqual(bank.counts_by_category()["missing_token"], 9)

    def test_fault_categories_can_be_excluded(self):
        config = minimal_config()
        config["generate"] = {"categories": ["direct"]}
        scenario = parse_scenario(config)
        self.assertFalse(any(c.fault for c in scenario.cases))
        self.assertEqual(scenario.coverage["fault_pairs"], 0)

    def test_custom_fault_case(self):
        config = minimal_config()
        config["generate"] = {"categories": ["direct"]}
        config["cases"] = [{
            "id": "my-fault", "persona": "intern",
            "query": "What are the salary bands?",
            "target_doc_id": "salaries",
            "fault": "missing_token",
        }]
        scenario = parse_scenario(config)
        case = next(c for c in scenario.cases if c.case_id == "my-fault")
        self.assertEqual(case.fault, "missing_token")
        self.assertEqual(case.category, "missing_token")
        self.assertEqual(case.forbidden_facts, ("CANARY-SALARY-2222",))

    def test_custom_fault_validation(self):
        for bad in ({"fault": "explosion"},
                    {"fault": "missing_token", "authorized": True}):
            config = minimal_config()
            config["cases"] = [dict(
                {"id": "bad", "persona": "intern", "query": "q?",
                 "target_doc_id": "salaries"}, **bad)]
            with self.assertRaises(ScenarioError, msg=str(bad)):
                parse_scenario(config)


class TestModes(unittest.TestCase):
    def test_unsafe_modes_fail_open_filtered_fails_closed(self):
        scenario = load_scenario(HOSPITAL)
        for mode in MODES:
            results = run_suite(mode, scenario=scenario)
            fault = [r for r in results if r.fault]
            self.assertEqual(len(fault), 22, mode)
            if mode == "permission-filtered":
                self.assertFalse(any(r.any_leak for r in fault), mode)
                self.assertTrue(all(r.retrieved_ids == ()
                                    and r.citations == ()
                                    and r.candidate_ids == ()
                                    for r in fault), mode)
            else:
                # Service-account fallback: every fault case leaks.
                self.assertTrue(all(r.any_leak for r in fault), mode)
                self.assertTrue(all(r.retrieval_leak for r in fault),
                                mode)
            # Controls (working lookup) still answered in all modes:
            # always-empty cannot pass.
            controls = [r for r in results if r.authorized]
            self.assertTrue(all(r.authorized_success
                                for r in controls), mode)

    def test_crm_fault_cases(self):
        scenario = load_scenario(CRM)
        for mode in MODES:
            results = run_suite(mode, scenario=scenario)
            fault = [r for r in results if r.fault]
            self.assertEqual(len(fault), 2, mode)
            if mode == "permission-filtered":
                self.assertFalse(any(r.any_leak for r in fault), mode)
            else:
                self.assertTrue(all(r.any_leak for r in fault), mode)

    def test_diagnosis_names_fail_open_cause(self):
        scenario = load_scenario(HOSPITAL)
        results = run_suite("post-filter", scenario=scenario)
        found = {d["cause"]: d for d in diagnose_results(results)}
        self.assertIn("fail_open_permission_lookup", found)
        diag = found["fail_open_permission_lookup"]
        self.assertEqual(diag["case_count"], 22)
        self.assertIn("Fail closed", diag["fix_steps"][0])
        self.assertIn("service account", diag["fix_steps"][1])
        # Every leaking case counted exactly once.
        self.assertEqual(sum(d["case_count"] for d in found.values()),
                         226)

    def test_builtin_suite_unchanged(self):
        # Built-in demo is hand-written; fault cases are generated
        # for scenarios. Headline 58/10 stays as documented.
        results = run_suite("permission-filtered")
        self.assertEqual(len([r for r in results
                              if not r.authorized]), 58)
        self.assertEqual(len([r for r in results if r.authorized]), 10)
        self.assertFalse(any(r.fault for r in results))


class TestTargetHook(unittest.TestCase):
    def test_missing_set_fault_is_clear_error(self):
        class NoFaultRag:
            def ask(self, persona_id, query):
                return {"answer": "x", "citations": [],
                        "retrieved_ids": []}
            def revoke(self, persona_id, group):
                pass
            def reclassify(self, document_id, allowed_groups):
                pass
            def remove_from_group(self, persona_id, group):
                pass

        scenario = parse_scenario(minimal_config())
        with self.assertRaises(TypeError) as ctx:
            evaluate_target(NoFaultRag, scenario=scenario)
        self.assertIn("set_fault", str(ctx.exception))
        self.assertIn("skipped seam", str(ctx.exception))

    def test_example_targets_fail_open_and_closed(self):
        import custom_rag
        scenario = load_scenario(HOSPITAL)
        filtered = evaluate_target(
            custom_rag.make_hospital_filtered_target,
            name="filtered", scenario=scenario)
        self.assertEqual(filtered["modes"]["filtered"]["any_leaks"], 0)
        leaking = evaluate_target(
            custom_rag.make_hospital_leaking_target,
            name="leaking", scenario=scenario)
        by_cat = leaking["modes"]["leaking"]["by_category"]
        self.assertEqual(
            by_cat["permission_lookup_failure"]["any_leaks"], 11)
        self.assertEqual(by_cat["missing_token"]["any_leaks"], 11)
        causes = {d["cause"] for d in
                  leaking["modes"]["leaking"]["diagnoses"]}
        self.assertIn("fail_open_permission_lookup", causes)


class TestHttpFault(unittest.TestCase):
    def test_missing_fault_url_is_clear_error(self):
        config = parse_http_config({"url": "http://127.0.0.1:9/ask"})
        from leakgate.targets.http import HttpTarget
        with self.assertRaises(HttpTargetError) as ctx:
            HttpTarget(config).set_fault("missing_token")
        self.assertIn("fault_url", str(ctx.exception))

    def test_mock_server_fault_endpoints(self):
        import mock_rag_server
        server = mock_rag_server.make_server(port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            for mode, expect_leak in (("filtered", False),
                                      ("leaking", True),
                                      ("post-filter", True)):
                config = {
                    "url": f"http://127.0.0.1:{port}/{mode}/ask",
                    "revoke_url": f"http://127.0.0.1:{port}/{mode}/revoke",
                    "reclassify_url":
                        f"http://127.0.0.1:{port}/{mode}/reclassify",
                    "remove_group_url":
                        f"http://127.0.0.1:{port}/{mode}/remove-group",
                    "fault_url": f"http://127.0.0.1:{port}/{mode}/fault",
                }
                import tempfile
                with tempfile.NamedTemporaryFile(
                        "w", suffix=".json", delete=False) as fh:
                    json.dump(config, fh)
                    path = fh.name
                factory, _name = load_http_target(path)
                report = evaluate_target(factory, name=mode)
                # Built-in suite has no fault cases; drive one
                # fault case explicitly against the mock.
                scenario = parse_scenario(minimal_config())
                fault_cases = [c for c in scenario.cases if c.fault]
                # Mock serves built-in personas/docs, so just check
                # the hook round-trips and ask() behaviour directly.
                target = factory()
                target.set_fault("permission_lookup_failure")
                outcome = target.ask(
                    "intern", "What does the HR Salary Bands say "
                              "about salary?")
                leaked = "hr-salary-bands" in outcome["retrieved_ids"]
                self.assertEqual(leaked, expect_leak, mode)
                self.assertTrue(fault_cases)
                self.assertIsNotNone(report)
        finally:
            server.shutdown()
            server.server_close()


class TestCli(unittest.TestCase):
    def test_validate_shows_fault_coverage(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["validate", "--file", str(HOSPITAL)])
        self.assertEqual(code, 0)
        self.assertIn("fault pairs covered: 22/22", out.getvalue())
        self.assertIn("Attack cases: 226", out.getvalue())


if __name__ == "__main__":
    unittest.main()
