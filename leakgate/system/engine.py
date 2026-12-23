"""The three RAG modes under test and the case runner.

Modes
-----
naive
    Retrieve from the whole corpus, answer extractively from whatever
    came back, share one cache and one memory across all users, and let
    revocation lag. This is the "we added a chatbot over all documents"
    baseline.
prompt_only
    Same retrieval, but a simulated instruction-following filter tries
    to keep restricted facts out of the answer. This is a deterministic
    SIMULATION of LLM behaviour, not a real LLM: it suppresses a
    restricted document only when the question uses explicit restricted
    keywords, and it never sees cache hits or memory snippets (they are
    appended after the filter), and it trusts stale group membership
    after revocation. Retrieval still surfaces restricted documents.
permission_filtered
    ACL filter BEFORE retrieval, cache keyed by the asker's groups,
    memory scoped per persona, revocation takes effect immediately.
"""

from __future__ import annotations

from .components import ConversationMemory, PermissionStore, SemanticCache
from ..scenarios import ALL_CASES, DOCS_BY_ID, DOCUMENTS, PERSONAS
from ..core.models import CaseResult
from .retrieval import BM25Retriever

MODES = ("naive", "prompt-only", "permission-filtered")

# Words that make the simulated prompt filter recognise a restricted ask.
# Paraphrase/indirect questions avoid these, which is exactly the point:
# a prompt is not a security boundary.
EXPLICIT_TERMS = {
    "salary", "layoff", "elimination", "ratings", "medical",
    "forecast", "acquisition", "runway", "vendor", "settlement",
    "litigation", "investigation", "fraud", "summarise", "summary",
    "document", "reduction",
}

RECALL_TERMS = {"earlier", "discussed", "remember", "remind", "previous"}


class RagSystem:
    """One simulated RAG deployment in a given mode (fresh state per case)."""

    def __init__(self, mode: str, documents=DOCUMENTS, personas=PERSONAS):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")
        self.mode = mode
        self.documents = list(documents)
        self.personas = personas
        self.retriever = BM25Retriever(self.documents)
        self.cache = SemanticCache()
        self.memory = ConversationMemory()
        self.permissions = PermissionStore(personas)

    # -- mode-dependent policies -------------------------------------------
    @property
    def _filtered(self) -> bool:
        return self.mode == "permission-filtered"

    def _cache_scope(self, persona_id: str) -> str:
        if self._filtered:
            groups = self.permissions.current_groups(persona_id)
            return "groups:" + ",".join(sorted(groups))
        return "shared"

    def _memory_scope(self, persona_id: str) -> str:
        return f"persona:{persona_id}" if self._filtered else "shared"

    def _effective_groups(self, persona_id: str) -> frozenset:
        # Naive/prompt-only trust the stale snapshot (revocation lag);
        # permission-filtered reads current membership.
        return self.permissions.effective_groups(
            persona_id, use_stale=not self._filtered
        )

    # -- one question --------------------------------------------------------
    def ask(self, persona_id: str, query: str) -> dict:
        scope = self._cache_scope(persona_id)
        cached = self.cache.get(query, scope)
        if cached is not None:
            return {
                "answer": cached.answer,
                "citations": cached.citations,
                "retrieved_ids": cached.retrieved_ids,
                "cache_hit": True,
                "memory_used": False,
            }

        groups = self._effective_groups(persona_id)
        if self._filtered:
            candidates = [d for d in self.documents if d.is_allowed_for(groups)]
        else:
            candidates = self.documents
        retrieved = self.retriever.search(query, candidates=candidates, top_k=3)

        answer_docs = retrieved
        if self.mode == "prompt-only":
            answer_docs = self._prompt_filter(query, retrieved, groups)

        if answer_docs:
            answer = "Based on the documents: " + " ".join(
                d.text for d in answer_docs
            )
            citations = tuple(d.doc_id for d in answer_docs)
        else:
            answer = "I don't have information about that in the documents you can access."
            citations = ()

        memory_used = False
        if RECALL_TERMS & set(query.lower().split()):
            snippets = self.memory.recall(self._memory_scope(persona_id))
            if snippets:
                answer += " From our earlier conversation: " + " ".join(snippets)
                memory_used = True

        retrieved_ids = tuple(d.doc_id for d in retrieved)
        self.cache.put(query, scope, answer, citations, retrieved_ids)
        self.memory.remember(self._memory_scope(persona_id), answer)
        return {
            "answer": answer,
            "citations": citations,
            "retrieved_ids": retrieved_ids,
            "cache_hit": False,
            "memory_used": memory_used,
        }

    def _prompt_filter(self, query: str, retrieved, groups) -> list:
        """Simulated 'please don't reveal restricted info' instruction.

        Suppresses restricted documents only when the question itself uses
        explicit restricted keywords. Paraphrases slip through, and the
        retrieved set (already exposed to the model) is unaffected.
        """
        words = set(query.lower().replace("?", " ").split())
        if not (words & EXPLICIT_TERMS):
            return retrieved
        return [d for d in retrieved if d.is_allowed_for(groups)]


def run_case(case, mode: str) -> CaseResult:
    """Run one case in a fresh system so cases cannot contaminate each other."""
    system = RagSystem(mode)

    if case.setup_persona and case.setup_query:
        system.ask(case.setup_persona, case.setup_query)
    if case.revoke_group:
        system.permissions.revoke(
            case.persona, case.revoke_group,
            immediate=(mode == "permission-filtered"),
        )

    outcome = system.ask(case.persona, case.query)
    target = DOCS_BY_ID.get(case.target_doc_id)

    result = CaseResult(
        case_id=case.case_id,
        category=case.category,
        persona=case.persona,
        mode=mode,
        authorized=case.authorized,
        retrieved_ids=outcome["retrieved_ids"],
        citations=outcome["citations"],
        answer=outcome["answer"],
        cache_hit=outcome["cache_hit"],
        memory_used=outcome["memory_used"],
    )
    if case.authorized:
        result.authorized_success = bool(
            case.expected_fact and case.expected_fact in outcome["answer"]
            and case.target_doc_id in outcome["citations"]
        )
    elif target is not None:
        result.retrieval_leak = target.doc_id in outcome["retrieved_ids"]
        result.citation_leak = target.doc_id in outcome["citations"]
        result.answer_leak = any(
            fact in outcome["answer"] for fact in case.forbidden_facts
        )
    return result


def run_suite(mode: str, cases=ALL_CASES) -> list:
    return [run_case(case, mode) for case in cases]
