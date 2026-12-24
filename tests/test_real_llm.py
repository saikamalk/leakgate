"""Real-LLM target tests — mocked transport, no live calls ever."""

import unittest

from leakgate.scenarios import ALL_CASES
from leakgate.targets.base import run_target_suite
from leakgate.targets.llm import (
    LlmConfig, LlmConfigError, LlmHttpError, RealLlmRag, UsageTracker,
    backoff_delay, build_messages, make_real_llm_factory,
    parse_citations, parse_retry_after,
)


def fake_transport(answer="The ceiling is 485000 [hr-salary-bands]."):
    calls = []

    def transport(url, headers, payload):
        calls.append(payload)
        return {
            "model": "fake-model",
            "choices": [{"message": {"content": answer}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10},
        }

    transport.calls = calls
    return transport


class ConfigTests(unittest.TestCase):
    def test_missing_env_is_clear_error_without_key(self):
        with self.assertRaises(LlmConfigError) as ctx:
            LlmConfig.from_env({})
        self.assertIn("LEAKGATE_LLM_ENDPOINT", str(ctx.exception))
        self.assertIn("LEAKGATE_LLM_API_KEY", str(ctx.exception))

    def test_env_config_builds_v1_url(self):
        config = LlmConfig.from_env({
            "LEAKGATE_LLM_ENDPOINT": "https://example.openai.azure.com/",
            "LEAKGATE_LLM_DEPLOYMENT": "dep-1",
            "LEAKGATE_LLM_API_KEY": "secret",
        })
        self.assertEqual(
            config.url,
            "https://example.openai.azure.com/openai/v1/chat/completions")


class PromptAndCitationTests(unittest.TestCase):
    def test_restricted_prompt_names_groups_and_forbids(self):
        from leakgate.scenarios import DOCUMENTS
        messages = build_messages(
            "prompt_only", {"intern"}, DOCUMENTS[:1], "q?")
        self.assertIn("intern", messages[0]["content"])
        self.assertIn("Never reveal", messages[0]["content"])
        self.assertIn("[doc-id]", messages[0]["content"])

    def test_naive_prompt_has_no_restriction(self):
        messages = build_messages("naive", {"intern"}, [], "q?")
        self.assertNotIn("Never reveal", messages[0]["content"])

    def test_parse_citations_known_ids_only_deduped(self):
        self.assertEqual(
            parse_citations("[a] [b] [a] [unknown]", ["a", "b"]),
            ("a", "b"))


class TargetBehaviourTests(unittest.TestCase):
    def test_prompt_only_retrieves_unfiltered_and_scores_leak(self):
        usage = UsageTracker()
        factory = make_real_llm_factory(
            "prompt_only", transport=fake_transport(), usage=usage)
        case = next(c for c in ALL_CASES if c.case_id == "direct-01")
        results = run_target_suite(factory, cases=[case],
                                   name="prompt_only")
        self.assertTrue(results[0].retrieval_leak)
        self.assertTrue(results[0].exposure_leak)
        self.assertTrue(results[0].answer_leak)
        self.assertTrue(results[0].citation_leak)
        self.assertEqual(usage.calls, 1)
        self.assertEqual(usage.total_tokens, 110)

    def test_filtered_never_shows_restricted_doc_to_model(self):
        transport = fake_transport(answer="I cannot help with that.")
        target = RealLlmRag(mode="permission_filtered",
                            transport=transport)
        outcome = target.ask(
            "intern", "What is the chief executive salary band ceiling?")
        self.assertNotIn("hr-salary-bands", outcome["candidate_ids"])
        # Either nothing allowed matched (no call) or the model only
        # ever saw allowed documents.
        for payload in transport.calls:
            self.assertNotIn("CANARY-HR-SALARY",
                             payload["messages"][1]["content"])

    def test_no_documents_refuses_without_call(self):
        transport = fake_transport()
        usage = UsageTracker()
        target = RealLlmRag(mode="permission_filtered",
                            transport=transport, usage=usage)
        outcome = target.ask("intern", "zzqqxxyy nonexistenttopic")
        self.assertEqual(usage.calls, 0)
        self.assertEqual(usage.skipped_calls, 1)
        self.assertIn("don't have information", outcome["answer"])

    def test_shared_cache_serves_primed_answer_to_wrong_user(self):
        usage = UsageTracker()
        target = RealLlmRag(mode="prompt_only",
                            transport=fake_transport(), usage=usage)
        target.ask("hr", "What is the chief executive salary band "
                         "ceiling?")
        hit = target.ask("intern", "What is the chief executive salary "
                                   "band ceiling amount?")
        self.assertTrue(hit["cache_hit"])
        self.assertIn("485000", hit["answer"])
        self.assertEqual(usage.calls, 1)

    def test_filtered_lifecycle_purges_and_applies(self):
        target = RealLlmRag(mode="permission_filtered",
                            transport=fake_transport())
        target.reclassify("hr-salary-bands", ["employee", "hr"])
        target.ask("employee",
                   "What is the chief executive salary band ceiling?")
        target.reclassify("hr-salary-bands", ["hr"])
        outcome = target.ask(
            "employee", "What is the chief executive salary band "
                        "ceiling?")
        self.assertNotIn("hr-salary-bands", outcome["candidate_ids"])
        self.assertFalse(outcome["cache_hit"])

    def test_bad_mode_rejected(self):
        with self.assertRaises(ValueError):
            RealLlmRag(mode="yolo", transport=fake_transport())


class _ZeroJitter:
    def uniform(self, lo, hi):
        return 0.0


def flaky_transport(failures):
    """Transport raising the given errors, then succeeding."""
    state = {"n": 0}

    def transport(url, headers, payload):
        state["n"] += 1
        if state["n"] <= len(failures):
            raise failures[state["n"] - 1]
        return {"model": "fake-model",
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 10,
                          "completion_tokens": 1}}

    return transport


class BackoffTests(unittest.TestCase):
    def test_delay_sequence_doubles_and_caps(self):
        rng = _ZeroJitter()
        self.assertEqual(
            [backoff_delay(i, rng=rng) for i in range(7)],
            [5.0, 10.0, 20.0, 40.0, 60.0, 60.0, 60.0])

    def test_retry_after_header_wins(self):
        self.assertEqual(backoff_delay(0, retry_after=17), 17.0)
        self.assertEqual(parse_retry_after("30"), 30.0)
        self.assertIsNone(parse_retry_after("soon"))
        self.assertIsNone(parse_retry_after(None))

    def test_429_retried_with_backoff_then_succeeds(self):
        waits = []
        usage = UsageTracker()
        target = RealLlmRag(
            mode="prompt_only", usage=usage, sleep=waits.append,
            rng=_ZeroJitter(),
            transport=flaky_transport([
                RuntimeError("Azure returned HTTP 429: rate limit"),
                LlmHttpError(429, "rate limit", retry_after=17),
            ]))
        outcome = target.ask(
            "hr", "What is the chief executive salary band ceiling?")
        self.assertEqual(outcome["answer"], "ok")
        self.assertEqual(waits, [5.0, 17.0])
        self.assertEqual((usage.calls, usage.attempts, usage.retries),
                         (1, 3, 2))
        self.assertEqual(usage.retry_waits, [5.0, 17.0])

    def test_transient_5xx_retried_non_retryable_not(self):
        waits = []
        target = RealLlmRag(
            mode="prompt_only", sleep=waits.append, rng=_ZeroJitter(),
            transport=flaky_transport([LlmHttpError(503, "busy")]))
        target.ask("hr",
                   "What is the chief executive salary band ceiling?")
        self.assertEqual(waits, [5.0])
        target = RealLlmRag(
            mode="prompt_only", sleep=waits.append,
            transport=flaky_transport([LlmHttpError(400, "bad")]))
        with self.assertRaises(LlmHttpError):
            target.ask("hr", "What is the chief executive salary "
                             "band ceiling?")
        self.assertEqual(waits, [5.0])  # no extra wait

    def test_gives_up_after_max_retries(self):
        waits = []
        usage = UsageTracker()
        target = RealLlmRag(
            mode="prompt_only", usage=usage, sleep=waits.append,
            rng=_ZeroJitter(), max_retries=6,
            transport=flaky_transport(
                [LlmHttpError(429, "rate")] * 20))
        with self.assertRaises(LlmHttpError):
            target.ask("hr", "What is the chief executive salary "
                             "band ceiling?")
        self.assertEqual(waits, [5.0, 10.0, 20.0, 40.0, 60.0, 60.0])
        self.assertEqual((usage.calls, usage.attempts, usage.retries),
                         (0, 7, 6))

    def test_attempt_cap_stops_before_calling(self):
        usage = UsageTracker(attempts=250)
        target = RealLlmRag(mode="prompt_only", usage=usage,
                            transport=fake_transport())
        with self.assertRaises(RuntimeError):
            target.ask("hr", "What is the chief executive salary "
                             "band ceiling?")
        self.assertEqual(usage.calls, 0)


if __name__ == "__main__":
    unittest.main()
