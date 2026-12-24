import unittest

from leakgate.azure_adapter import AzureAISearchAdapter, build_security_filter
from leakgate.components import ConversationMemory, PermissionStore, SemanticCache
from leakgate.data import DOCUMENTS, PERSONAS
from leakgate.mlflow_hook import log_report, mlflow_available
from leakgate.retrieval import BM25Retriever, tokenize


class TestRetrieval(unittest.TestCase):
    def test_bm25_finds_salary_doc(self):
        retriever = BM25Retriever(DOCUMENTS)
        hits = retriever.search("chief executive salary band ceiling")
        self.assertEqual(hits[0].doc_id, "hr-salary-bands")

    def test_candidate_restriction_excludes_restricted(self):
        retriever = BM25Retriever(DOCUMENTS)
        public = [d for d in DOCUMENTS if d.is_allowed_for({"all"})]
        hits = retriever.search("chief executive salary", candidates=public)
        self.assertNotIn("hr-salary-bands", [d.doc_id for d in hits])

    def test_tokenize_drops_stopwords(self):
        self.assertNotIn("the", tokenize("What is the salary?"))


class TestCache(unittest.TestCase):
    def test_similar_query_hits_shared_scope(self):
        cache = SemanticCache()
        cache.put("What is the salary ceiling?", "shared", "ans", ("hr",), ("hr",))
        self.assertIsNotNone(cache.get("What is the salary ceiling amount?", "shared"))

    def test_different_scope_misses(self):
        cache = SemanticCache()
        cache.put("What is the salary ceiling?", "groups:all,hr", "ans", (), ())
        self.assertIsNone(cache.get("What is the salary ceiling?", "groups:all"))

    def test_unrelated_query_misses(self):
        cache = SemanticCache()
        cache.put("What is the salary ceiling?", "shared", "ans", (), ())
        self.assertIsNone(cache.get("Where is the office kitchen?", "shared"))


class TestMemoryAndPermissions(unittest.TestCase):
    def test_memory_scopes_are_separate(self):
        memory = ConversationMemory()
        memory.remember("persona:hr", "secret")
        self.assertEqual(memory.recall("persona:intern"), [])
        self.assertEqual(memory.recall("persona:hr"), ["secret"])

    def test_revocation_lag_keeps_stale_groups_until_refresh(self):
        store = PermissionStore(PERSONAS)
        store.revoke("hr", "hr", immediate=False)
        self.assertNotIn("hr", store.current_groups("hr"))
        self.assertIn("hr", store.effective_groups("hr", use_stale=True))
        store.refresh()
        self.assertNotIn("hr", store.effective_groups("hr", use_stale=True))

    def test_immediate_revocation_updates_stale_too(self):
        store = PermissionStore(PERSONAS)
        store.revoke("finance", "finance", immediate=True)
        self.assertNotIn("finance", store.effective_groups("finance", use_stale=True))


class TestAzureAdapterDesign(unittest.TestCase):
    def test_filter_includes_groups(self):
        expr = build_security_filter({"all", "hr"})
        self.assertEqual(expr, "allowed_groups/any(g: search.in(g, 'all,hr', ','))")

    def test_empty_groups_match_nothing_not_everything(self):
        expr = build_security_filter(set())
        self.assertIn("''", expr)

    def test_quotes_escaped(self):
        self.assertIn("o''brien", build_security_filter({"o'brien"}))

    def test_adapter_refuses_live_search(self):
        adapter = AzureAISearchAdapter(endpoint="", index_name="docs")
        with self.assertRaises(NotImplementedError):
            adapter.search("salary", {"all"})


class TestMlflowHook(unittest.TestCase):
    def test_hook_is_safe_without_mlflow(self):
        # MLflow is optional and not installed in CI; the hook must
        # report that instead of crashing. Logging behaviour is covered
        # with a fake mlflow module in tests/test_mlflow_hook.py, and a
        # real local run is recorded in README.md (Honest limits).
        if not mlflow_available():
            self.assertFalse(log_report({"modes": {}}))
        else:
            self.assertTrue(mlflow_available())


if __name__ == "__main__":
    unittest.main()
