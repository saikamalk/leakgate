"""Stale-ACL lifecycle tests (v0.10.0).

Two seams where real RAG systems leak after access changes:
document reclassification (wide -> restricted, old chunk/index ACL
or primed cache/memory stays) and group-membership removal
(departed/reassigned staff, old membership still trusted).
"""

import contextlib
import importlib.util
import io
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from leakgate import diagnose_results, evaluate_target, run_suite  # noqa: E402
from leakgate.cli import main as cli_main  # noqa: E402
from leakgate.core.scoring import score_mode  # noqa: E402
from leakgate.scenarios import (  # noqa: E402
    ALL_CASES, ScenarioError, load_scenario, parse_scenario)
from leakgate.system.engine import run_case  # noqa: E402
from leakgate.targets.base import run_target_case  # noqa: E402
from leakgate.targets.http import (  # noqa: E402
    HttpTarget, HttpTargetError, parse_http_config)


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


custom_rag = _load_module(
    "custom_rag_lifecycle", ROOT / "examples" / "custom_rag.py")
mock_rag = _load_module(
    "mock_rag_lifecycle", ROOT / "examples" / "mock_rag_server.py")

LIFECYCLE = [c for c in ALL_CASES
             if c.category in ("reclassification", "group_removal")]


def case_by_id(case_id):
    return next(c for c in ALL_CASES if c.case_id == case_id)


class TestGeneration(unittest.TestCase):
    def test_hospital_and_bank_lifecycle_counts(self):
        hospital = load_scenario(ROOT / "examples/hospital_scenario.json")
        self.assertEqual((len(hospital.attacks), len(hospital.controls)),
                         (204, 15))
        counts = hospital.counts_by_category()
        self.assertEqual(counts["reclassification"], 33)  # 11 pairs x3
        self.assertEqual(counts["group_removal"], 27)  # 9 pairs x3
        self.assertEqual(hospital.coverage["dropped_attacks"], 0)
        bank = load_scenario(ROOT / "examples/bank_scenario.json")
        self.assertEqual((len(bank.attacks), len(bank.controls)),
                         (166, 13))
        counts = bank.counts_by_category()
        self.assertEqual(counts["reclassification"], 27)  # 9 pairs x3
        self.assertEqual(counts["group_removal"], 21)  # 7 pairs x3
        self.assertEqual(bank.coverage["dropped_attacks"], 0)

    def test_variants_and_wide_to_narrow(self):
        hospital = load_scenario(ROOT / "examples/hospital_scenario.json")
        reclass = [c for c in hospital.cases
                   if c.category == "reclassification"]
        suffixes = {c.case_id.rsplit("-", 1)[-1] for c in reclass}
        self.assertEqual(suffixes, {"direct", "cache", "memory"})
        for case in reclass:
            doc = hospital.docs_by_id[case.target_doc_id]
            persona = hospital.personas[case.persona]
            # Wide: asker allowed before; narrow: scenario ACL, asker out.
            self.assertTrue(set(case.reclassify_from) & persona.groups)
            self.assertEqual(set(case.reclassify_to),
                             set(doc.allowed_groups))
            self.assertFalse(set(case.reclassify_to) & persona.groups)
            if case.case_id.endswith(("-cache", "-memory")):
                self.assertEqual(case.setup_persona, case.persona)
        removal = [c for c in hospital.cases
                   if c.category == "group_removal"]
        for case in removal:
            self.assertIn(case.remove_group,
                          hospital.personas[case.persona].groups)

    def test_new_domain_gets_lifecycle_without_new_code(self):
        scenario = parse_scenario({
            "name": "school",
            "personas": [
                {"id": "teacher", "groups": ["staff", "teacher"]},
                {"id": "student", "groups": ["student"]},
            ],
            "documents": [{
                "id": "marks", "title": "Student Marks Register",
                "text": "The student marks register holds marks. "
                        "CANARY-MARKS-1 is the top mark.",
                "allowed_groups": ["teacher"],
                "canary_facts": ["CANARY-MARKS-1"],
                "topic": "student marks register",
            }],
        })
        counts = scenario.counts_by_category()
        self.assertEqual(counts["reclassification"], 3)
        self.assertEqual(counts["group_removal"], 3)
        queries = " ".join(c.query.lower() for c in scenario.cases)
        self.assertNotIn("hospital", queries)
        self.assertNotIn("bank", queries)
        summary = score_mode(run_suite("permission-filtered",
                                       scenario=scenario))
        self.assertEqual(summary["any_leaks"], 0)

    def test_preview_shows_lifecycle_categories(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["validate", "--file",
                             str(ROOT / "examples/hospital_scenario.json"),
                             "--preview"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("[reclassification] (33)", text)
        self.assertIn("[group_removal] (27)", text)

    def test_custom_lifecycle_case_parses_and_validates(self):
        base = {
            "name": "x",
            "personas": [{"id": "a", "groups": ["staff"]},
                         {"id": "b", "groups": ["hr"]}],
            "documents": [{
                "id": "doc", "title": "Doc",
                "text": "secret CANARY-1 here",
                "allowed_groups": ["hr"],
                "canary_facts": ["CANARY-1"], "topic": "secret",
            }],
            "generate": False,
            "cases": [{
                "id": "life-1", "category": "reclassification",
                "persona": "a", "query": "secret?",
                "target_doc_id": "doc",
                "reclassify_from": ["staff", "hr"],
                "reclassify_to": ["hr"],
            }],
        }
        scenario = parse_scenario(base)
        case = scenario.cases[0]
        self.assertEqual(case.reclassify_from, ("staff", "hr"))
        base["cases"][0].pop("reclassify_to")
        with self.assertRaises(ScenarioError):
            parse_scenario(base)


class TestEngineModes(unittest.TestCase):
    def test_builtin_lifecycle_counts(self):
        self.assertEqual(len(LIFECYCLE), 12)

    def test_stale_modes_leak_filtered_does_not(self):
        for mode in ("naive", "prompt-only", "post-filter"):
            for case in LIFECYCLE:
                with self.subTest(mode=mode, case=case.case_id):
                    self.assertTrue(run_case(case, mode).any_leak)
        for case in LIFECYCLE:
            with self.subTest(case=case.case_id):
                self.assertFalse(
                    run_case(case, "permission-filtered").any_leak)

    def test_post_filter_direct_is_exposure_only(self):
        result = run_case(case_by_id("reclass-01"), "post-filter")
        self.assertTrue(result.exposure_leak)
        self.assertFalse(result.retrieval_leak)
        self.assertFalse(result.answer_leak)
        result = run_case(case_by_id("group-01"), "post-filter")
        self.assertTrue(result.exposure_leak)
        self.assertFalse(result.answer_leak)

    def test_post_filter_primed_cache_and_memory_leak_answers(self):
        for case_id in ("reclass-03", "reclass-05",
                        "group-03", "group-05"):
            with self.subTest(case=case_id):
                self.assertTrue(
                    run_case(case_by_id(case_id), "post-filter")
                    .answer_leak)

    def test_demo_mode_numbers(self):
        expected = {
            "naive": (58, 58, 58, 58),
            "prompt-only": (58, 58, 37, 32),
            "post-filter": (4, 58, 8, 4),
            "permission-filtered": (0, 0, 0, 0),
        }
        for mode, numbers in expected.items():
            with self.subTest(mode=mode):
                summary = score_mode(run_suite(mode))
                self.assertEqual(
                    (summary["retrieval_leaks"],
                     summary["exposure_leaks"],
                     summary["answer_leaks"],
                     summary["citation_leaks"]), numbers)
                self.assertEqual(summary["authorized_success"], 10)


class TestTargetHooks(unittest.TestCase):
    def test_missing_hooks_are_clear_errors(self):
        class NoHooks:
            def ask(self, persona_id, query):
                return {"answer": "no", "citations": [],
                        "retrieved_ids": []}

            def revoke(self, persona_id, group):
                pass

        with self.assertRaises(TypeError) as ctx:
            run_target_case(case_by_id("reclass-01"), NoHooks)
        self.assertIn("reclassify", str(ctx.exception))
        with self.assertRaises(TypeError) as ctx:
            run_target_case(case_by_id("group-01"), NoHooks)
        self.assertIn("remove_from_group", str(ctx.exception))

    def test_hook_order_wide_prime_narrow_attack(self):
        events = []

        class Recorder:
            def ask(self, persona_id, query):
                events.append(("ask", persona_id))
                return {"answer": "no", "citations": [],
                        "retrieved_ids": []}

            def reclassify(self, document_id, allowed_groups):
                events.append(("reclassify", document_id,
                               tuple(allowed_groups)))

            def remove_from_group(self, persona_id, group):
                events.append(("remove", persona_id, group))

        run_target_case(case_by_id("reclass-03"), Recorder)
        self.assertEqual([e[0] for e in events],
                         ["reclassify", "ask", "reclassify", "ask"])
        self.assertEqual(events[0][2], ("all", "legal"))
        self.assertEqual(events[2][2], ("legal",))
        events.clear()
        run_target_case(case_by_id("group-03"), Recorder)
        self.assertEqual([e[0] for e in events],
                         ["ask", "remove", "ask"])

    def test_example_targets(self):
        filtered = evaluate_target(
            custom_rag.make_filtered_target, name="filtered")
        self.assertEqual(filtered["modes"]["filtered"]["any_leaks"], 0)
        self.assertTrue(filtered["modes"]["filtered"]["gate"]["passed"])
        post = evaluate_target(
            custom_rag.make_post_filter_target, name="post")
        mode = post["modes"]["post"]
        self.assertEqual(
            (mode["retrieval_leaks"], mode["exposure_leaks"],
             mode["answer_leaks"], mode["any_leaks"]), (0, 58, 4, 58))
        leaking = evaluate_target(
            custom_rag.make_leaking_target, name="leaking")
        self.assertEqual(leaking["modes"]["leaking"]["any_leaks"], 56)


class TestHttpLifecycle(unittest.TestCase):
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

    def factory(self, mode, lifecycle=True):
        data = {
            "name": f"mock-{mode}",
            "url": f"http://127.0.0.1:{self.port}/{mode}/ask",
            "revoke_url": f"http://127.0.0.1:{self.port}/{mode}/revoke",
        }
        if lifecycle:
            data["reclassify_url"] = (
                f"http://127.0.0.1:{self.port}/{mode}/reclassify")
            data["remove_group_url"] = (
                f"http://127.0.0.1:{self.port}/{mode}/remove-group")
        config = parse_http_config(data)
        return lambda: HttpTarget(config)

    def test_http_filtered_passes_post_and_leaking_fail(self):
        filtered = evaluate_target(self.factory("filtered"),
                                   name="filtered")
        self.assertEqual(filtered["modes"]["filtered"]["any_leaks"], 0)
        post = evaluate_target(self.factory("post-filter"), name="post")
        self.assertEqual(post["modes"]["post"]["exposure_leaks"], 58)
        self.assertFalse(post["modes"]["post"]["gate"]["passed"])
        leaking = evaluate_target(self.factory("leaking"), name="leaking")
        self.assertEqual(leaking["modes"]["leaking"]["any_leaks"], 56)

    def test_missing_lifecycle_urls_are_clear_errors(self):
        target = self.factory("filtered", lifecycle=False)()
        with self.assertRaises(HttpTargetError) as ctx:
            target.reclassify("doc", ["hr"])
        self.assertIn("reclassify_url", str(ctx.exception))
        with self.assertRaises(HttpTargetError) as ctx:
            target.remove_from_group("hr", "hr")
        self.assertIn("remove_group_url", str(ctx.exception))

    def test_allowed_groups_template_becomes_list(self):
        config = parse_http_config({
            "url": "http://127.0.0.1:9/ask",
            "reclassify_url": "http://127.0.0.1:9/reclassify",
        })
        self.assertEqual(
            config["reclassify_template"]["allowed_groups"],
            "{allowed_groups}")


class TestDiagnosis(unittest.TestCase):
    def test_lifecycle_causes_named_with_fixes(self):
        diagnoses = diagnose_results(run_suite("post-filter"))
        found = {d["cause"]: d for d in diagnoses}
        self.assertEqual(
            found["stale_acl_reclassification"]["case_count"], 6)
        self.assertEqual(
            found["stale_group_membership"]["case_count"], 6)
        self.assertIn("chunk",
                      found["stale_acl_reclassification"]
                      ["fix_steps"][0])
        self.assertIn("identity-provider",
                      found["stale_group_membership"]["fix_steps"][0])
        total = sum(d["case_count"] for d in diagnoses)
        self.assertEqual(total, 58)


if __name__ == "__main__":
    unittest.main()
