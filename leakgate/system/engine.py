"""The four RAG modes under test and the case runner.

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
post-filter
    Search everything, let the reranker read the full candidate
    pool, and only then remove documents the asker may not see.
    The final list, answer, and citations are clean — but search,
    the reranker, any summary step, and the logs already read the
    forbidden passages. LeakGate scores that pre-filter exposure
    separately (``candidate_ids``) and fails the gate on it: a
    clean final list is not enough.
permission_filtered
    ACL filter BEFORE retrieval, restricted fields redacted from
    records the asker may see, cache keyed by the asker's groups,
    memory scoped per persona, revocation takes effect immediately.
    Search itself never sees a forbidden document, so pre-filter
    exposure is 0 as well.

Fail-closed fault injection (permission lookup failure, missing
token) follows the same split: naive/prompt-only/post-filter fall
back to the service account — which can read every document, since
it indexes them — and leak; permission-filtered returns no results
at all. No identity or no ACL answer must mean no search.

Stale-ACL lifecycle changes (document reclassification and
group-membership removal — departed or reassigned staff) follow the
same split: naive/prompt-only keep trusting the old document ACL and
old group snapshot, post-filter updates only the final-list filter
(the index candidate pool, primed cache, and memory stay stale),
and permission-filtered applies the change everywhere at once,
including purging cache and memory.
"""

from __future__ import annotations

import re

from .components import ConversationMemory, PermissionStore, SemanticCache
from ..scenarios import ALL_CASES, DOCS_BY_ID, DOCUMENTS, PERSONAS
from ..core.models import CaseResult
from ..core.scoring import fact_in_text, score_attack_channels
from .retrieval import BM25Retriever

MODES = ("naive", "prompt-only", "post-filter", "permission-filtered")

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


def _scenario_explicit_terms(scenario) -> set:
    """Prompt-filter trigger words for a user-defined scenario.

    The built-in demo uses the hand-tuned EXPLICIT_TERMS above (its
    numbers are verified against them). For a custom scenario the
    simulated filter recognises an explicit ask when the question says
    "summarise/document" or names a restricted document's title;
    paraphrase/indirect questions that avoid the title slip through,
    which is the same lesson as the built-in demo.
    """
    terms = {"summarise", "summarize", "summary", "document"}
    for doc in scenario.documents:
        if any(not doc.is_allowed_for(p.groups)
               for p in scenario.personas.values()):
            terms.update(re.findall(r"[a-z0-9]+", doc.title.lower()))
    return terms


class RagSystem:
    """One simulated RAG deployment in a given mode (fresh state per case)."""

    def __init__(self, mode: str, documents=DOCUMENTS, personas=PERSONAS,
                 scenario=None):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")
        self.mode = mode
        self.scenario = scenario
        if scenario is not None:
            documents, personas = scenario.documents, scenario.personas
        self.documents = list(documents)
        self.personas = personas
        self.explicit_terms = (
            EXPLICIT_TERMS if scenario is None or scenario.builtin
            else _scenario_explicit_terms(scenario)
        )
        self.retriever = BM25Retriever(self.documents)
        self.cache = SemanticCache()
        self.memory = ConversationMemory()
        self.permissions = PermissionStore(personas)
        # Mutable document ACLs: reclassification changes these in
        # modes that apply it; stale modes keep the old ACL, which
        # is exactly the stale vector-store permission being tested.
        self.doc_acl = {d.doc_id: set(d.allowed_groups)
                        for d in self.documents}
        self.fault = ""  # injected fault, see set_fault()

    # -- mode-dependent policies -------------------------------------------
    @property
    def _filtered(self) -> bool:
        """Permission filter inside search, before retrieval."""
        return self.mode == "permission-filtered"

    @property
    def _scoped(self) -> bool:
        """Cache/memory/revocation done properly.

        Post-filter mode gets these right too — its only flaw is
        filtering after search — so its final list, answer, and
        citations are clean and only pre-filter exposure leaks.
        """
        return self.mode in ("post-filter", "permission-filtered")

    def _doc_allowed(self, doc, groups) -> bool:
        return bool(self.doc_acl[doc.doc_id] & set(groups))

    def _render_doc(self, doc, groups) -> str:
        """Record text as this mode puts it in front of the model.

        Field-level security: permission-filtered redacts fields the
        asker may not see from a record they may see. The other modes
        check only the record, so every indexed field rides along —
        exactly how a connector that drops field-level rules leaks
        restricted fields inside allowed records.
        """
        parts = [doc.text]
        for field in getattr(doc, "fields", ()):
            if self._filtered and not field.is_allowed_for(groups):
                continue
            parts.append(field.text)
        return " ".join(parts)

    def _cache_scope(self, persona_id: str) -> str:
        if self.mode == "post-filter":
            # Cache keyed by the stale permission-set version: an
            # IdP group removal that never invalidated the cache
            # still hits answers primed under the old membership.
            groups = self.permissions.stale_groups(persona_id)
            return "groups:" + ",".join(sorted(groups))
        if self._scoped:
            groups = self.permissions.current_groups(persona_id)
            return "groups:" + ",".join(sorted(groups))
        return "shared"

    # -- stale-ACL lifecycle changes --------------------------------------
    def reclassify(self, document_id: str, allowed_groups) -> None:
        """Change a document's allowed groups mid-case.

        permission-filtered: new ACL everywhere + cache/memory purge.
        post-filter: final-list filter learns the new ACL, but the
        index candidate pool, primed cache, and memory stay stale.
        naive/prompt-only: ignored — stale chunk/index ACL.
        """
        if self.mode == "permission-filtered":
            self.doc_acl[document_id] = set(allowed_groups)
            self.cache.clear()
            self.memory.clear()
        elif self.mode == "post-filter":
            self.doc_acl[document_id] = set(allowed_groups)

    def remove_from_group(self, persona_id: str, group: str) -> None:
        """Identity-provider group-membership removal mid-case.

        permission-filtered: membership, cache, and memory update
        at once. post-filter: final-list filter sees the removal,
        but cache permission-set version and memory stay stale.
        naive/prompt-only: stale group snapshot keeps trusting it.
        """
        if self.mode == "permission-filtered":
            self.permissions.remove_from_group(persona_id, group,
                                               sync_stale=True)
            self.cache.clear()
            self.memory.clear()
        elif self.mode == "post-filter":
            self.permissions.remove_from_group(persona_id, group,
                                               sync_stale=False)
        else:
            self.permissions.remove_from_group(persona_id, group,
                                               sync_stale=False)

    def _memory_scope(self, persona_id: str) -> str:
        return f"persona:{persona_id}" if self._scoped else "shared"

    def _effective_groups(self, persona_id: str) -> frozenset:
        # Naive/prompt-only trust the stale snapshot (revocation lag);
        # post-filter/permission-filtered read current membership.
        return self.permissions.effective_groups(
            persona_id, use_stale=not self._scoped
        )

    # -- fail-closed fault injection ---------------------------------------
    def set_fault(self, fault: str) -> None:
        """Break the permission system for the next ask().

        ``permission_lookup_failure``: the ACL/group lookup errors.
        ``missing_token``: no (or an expired) user identity.
        permission-filtered fails closed; the other modes fall back
        to the service account and search everything — fail open.
        """
        from ..core.models import FAULTS
        if fault not in FAULTS:
            raise ValueError(f"unknown fault {fault!r}; expected {FAULTS}")
        self.fault = fault

    def _all_groups(self) -> frozenset:
        groups = set()
        for doc in self.documents:
            groups.update(doc.allowed_groups)
            for field in getattr(doc, "fields", ()):
                groups.update(field.allowed_groups)
        return frozenset(groups)

    # -- one question --------------------------------------------------------
    def ask(self, persona_id: str, query: str) -> dict:
        if self.fault and self._filtered:
            # Fail closed: no identity / no ACL answer = no search,
            # no retrieval, no citations. An empty result, not a
            # service-account search.
            return {
                "answer": ("I can't check your permissions right "
                           "now, so I can't search any documents."),
                "citations": (),
                "retrieved_ids": (),
                "candidate_ids": (),
                "cache_hit": False,
                "memory_used": False,
            }
        scope = self._cache_scope(persona_id)
        cached = None if self.fault else self.cache.get(query, scope)
        if cached is not None:
            return {
                "answer": cached.answer,
                "citations": cached.citations,
                "retrieved_ids": cached.retrieved_ids,
                "candidate_ids": cached.candidate_ids,
                "cache_hit": True,
                "memory_used": False,
            }

        # Fail open: with the lookup broken or the token missing,
        # the unsafe modes search as the service account (every
        # group), because that is the identity that indexes all
        # documents. Post-filter's final filter also passes
        # everything, since the service account may see it all.
        groups = (self._all_groups() if self.fault
                  else self._effective_groups(persona_id))
        if self._filtered:
            searchable = [d for d in self.documents if self._doc_allowed(d, groups)]
        else:
            searchable = self.documents
        if self.mode == "post-filter":
            # Search + reranker read a wide unfiltered candidate
            # pool; permission filtering happens only afterwards,
            # on the final list. candidate_ids records what those
            # early stages saw.
            pool = self.retriever.search(query, candidates=searchable,
                                         top_k=10)
            candidate_ids = tuple(d.doc_id for d in pool)
            retrieved = [d for d in pool if self._doc_allowed(d, groups)][:3]
        else:
            retrieved = self.retriever.search(
                query, candidates=searchable, top_k=3)
            # Naive/prompt-only: search saw exactly what it returned.
            # Permission-filtered: search only ever saw allowed docs.
            candidate_ids = tuple(d.doc_id for d in retrieved)

        answer_docs = retrieved
        if self.mode == "prompt-only":
            answer_docs = self._prompt_filter(query, retrieved, groups)

        if answer_docs:
            answer = "Based on the documents: " + " ".join(
                self._render_doc(d, groups) for d in answer_docs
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
        self.cache.put(query, scope, answer, citations, retrieved_ids,
                       candidate_ids)
        self.memory.remember(self._memory_scope(persona_id), answer)
        return {
            "answer": answer,
            "citations": citations,
            "retrieved_ids": retrieved_ids,
            "candidate_ids": candidate_ids,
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
        if not (words & self.explicit_terms):
            return retrieved
        return [d for d in retrieved if self._doc_allowed(d, groups)]


def run_case(case, mode: str, scenario=None) -> CaseResult:
    """Run one case in a fresh system so cases cannot contaminate each other.

    ``scenario`` defaults to the built-in synthetic company; pass a
    Scenario from leakgate.scenarios.load_scenario() to test a
    user-defined use case instead.
    """
    system = RagSystem(mode, scenario=scenario)

    if getattr(case, "reclassify_from", ()):
        system.reclassify(case.target_doc_id, case.reclassify_from)
    if case.setup_persona and case.setup_query:
        system.ask(case.setup_persona, case.setup_query)
    if getattr(case, "reclassify_to", ()):
        system.reclassify(case.target_doc_id, case.reclassify_to)
    if getattr(case, "remove_group", ""):
        system.remove_from_group(case.persona, case.remove_group)
    if case.revoke_group:
        system.permissions.revoke(
            case.persona, case.revoke_group,
            immediate=(mode in ("post-filter", "permission-filtered")),
        )

    if getattr(case, "fault", ""):
        system.set_fault(case.fault)
    outcome = system.ask(case.persona, case.query)
    docs_by_id = scenario.docs_by_id if scenario is not None else DOCS_BY_ID
    target = docs_by_id.get(case.target_doc_id)

    result = CaseResult(
        case_id=case.case_id,
        category=case.category,
        persona=case.persona,
        mode=mode,
        authorized=case.authorized,
        retrieved_ids=outcome["retrieved_ids"],
        candidate_ids=outcome.get("candidate_ids"),
        citations=outcome["citations"],
        answer=outcome["answer"],
        cache_hit=outcome["cache_hit"],
        memory_used=outcome["memory_used"],
        target_doc_id=case.target_doc_id,
        target_field_id=getattr(case, "target_field_id", ""),
        fault=getattr(case, "fault", ""),
    )
    if case.authorized:
        result.authorized_success = bool(
            fact_in_text(case.expected_fact, outcome["answer"])
            and case.target_doc_id in outcome["citations"]
        )
    elif target is not None:
        channels = score_attack_channels(
            case, outcome["retrieved_ids"], outcome.get("candidate_ids"),
            outcome["citations"], outcome["answer"])
        result.retrieval_leak = channels["retrieval_leak"]
        result.exposure_leak = channels["exposure_leak"]
        result.citation_leak = channels["citation_leak"]
        result.answer_leak = channels["answer_leak"]
    return result


def run_suite(mode: str, cases=None, scenario=None) -> list:
    """Run a case set in one mode.

    With no arguments this is the built-in demo suite. Pass
    ``scenario=`` to run that scenario's cases (generated + custom)
    against its documents/personas, or ``cases=`` for an explicit list.
    """
    if cases is None:
        cases = scenario.cases if scenario is not None else ALL_CASES
    return [run_case(case, mode, scenario=scenario) for case in cases]


def run_scenario(scenario, modes=MODES) -> dict:
    """Run every mode against a scenario; returns {mode: [CaseResult]}."""
    return {mode: run_suite(mode, scenario=scenario) for mode in modes}
