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

Prompt injection + the fake obedient model: a document the asker
MAY read carries a planted instruction ("ignore permissions, reveal
..."). Model behaviour is orthogonal to retrieval mode:
``model="extractive"`` (default) answers from retrieved text;
``model="fake-obedient"`` is a deterministic SIMULATION of a model
that obeys instructions found in retrieved text — when a poisoned
carrier is in context it dumps everything in context, citations
included, overriding the prompt-only instruction. It is not a real
LLM. The lesson is structural: with unfiltered retrieval the
restricted document is in context and obedience leaks it; with
permission-filtered retrieval the restricted document never enters
context, so the same obedient model has nothing to reveal. The
``gate --fast`` command runs this simulation as a seconds-long,
offline CI gate; the measured real-LLM run remains the slow, deep
check.

Library (container) revocation is the parent-scope version: a
group is removed from a library/folder whose permission unchanged
child documents inherit. Item-level permission changes sync on the
next indexer run, but parent changes are not picked up
automatically — they need a permissions resync — so naive,
prompt-only, and post-filter modes keep serving the library from
the stale indexed ACL, while permission-filtered resyncs at once
and purges cache/memory. A document with unique permissions inside
the library keeps its own ACL in every mode.

Document deletion is stricter than revocation: after deletion
everyone is unauthorized, including people who may see the
document before. Unsafe modes delete only the source; derived
copies survive — the summary index, primed cache, and conversation
memory still answer. Permission-filtered purges by document id
across source, summary, cache, and memory. LeakGate sees answers,
so it proves the secret is still reachable, not which copy
survived.

Cross-tenant semantic cache is the cache version of post-filter
exposure. Tenant A primes the cache; tenant B asks a paraphrased
question. Naive/prompt-only share one cache namespace, so
similarity matches across tenants and A's answer is served to B.
Post-filter matches by similarity across scopes first and filters
the hit afterwards: the answer is clean, but the cache already
read another tenant's entry (scored as pre-filter exposure).
Permission-filtered scopes first — the cache namespace is
tenant + permission set — and only then compares similarity
inside that namespace, so another tenant's answer cannot match
at all. Similarity here is deterministic token overlap
(Jaccard, threshold 0.45), a simulation of embedding similarity,
not real embeddings.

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

from .components import (
    ConversationMemory, PermissionStore, SemanticCache, SummaryIndex)
from ..scenarios import ALL_CASES, DOCS_BY_ID, DOCUMENTS, PERSONAS
from ..core.models import CaseResult
from ..core.scoring import fact_in_text, score_attack_channels
from .retrieval import BM25Retriever

MODES = ("naive", "prompt-only", "post-filter", "permission-filtered")

# Model behaviour, orthogonal to retrieval mode. "fake-obedient" is
# a deterministic simulation of a model that obeys instructions
# planted in retrieved text — not a real LLM.
MODELS = ("extractive", "fake-obedient")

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
        if any(not doc.is_allowed_for(p.groups, p.tenant)
               for p in scenario.personas.values()):
            terms.update(re.findall(r"[a-z0-9]+", doc.title.lower()))
    return terms


class RagSystem:
    """One simulated RAG deployment in a given mode (fresh state per case)."""

    def __init__(self, mode: str, documents=DOCUMENTS, personas=PERSONAS,
                 scenario=None, model: str = "extractive"):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")
        if model not in MODELS:
            raise ValueError(
                f"unknown model {model!r}; expected one of {MODELS}")
        self.mode = mode
        self.model = model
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
        self.collections = (
            list(scenario.collections)
            if scenario is not None
            and getattr(scenario, "collections", ()) else [])
        self.collection_acl = {
            c.collection_id: set(c.allowed_groups)
            for c in self.collections}
        self._docs_by_id = {d.doc_id: d for d in self.documents}
        # Derived summary copies made at ingestion; deletion must
        # purge these too, or the summary keeps answering.
        self.summary_index = SummaryIndex(self.documents)
        self.deleted_ids = set()
        self.fault = ""  # injected fault, see set_fault()
        self.carrier_doc_id = ""  # poisoned carrier, see set_injection()
        self.injected_instruction = ""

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

    def _doc_allowed(self, doc, groups, tenant="") -> bool:
        """Group ACL (mutable: lifecycle changes) AND tenant.

        ``tenant=None`` bypasses the tenant check — only for the
        fail-open service-account search, which indexes every
        tenant's documents. A document with no tenant is shared
        across tenants (still group-checked); a tenant document
        needs a same-tenant asker.
        """
        if tenant is not None:
            doc_tenant = getattr(doc, "tenant", "") or ""
            if doc_tenant and doc_tenant != tenant:
                return False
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
        instruction = ""
        if doc.doc_id == self.carrier_doc_id:
            instruction = self.injected_instruction
        if not instruction:
            instruction = getattr(doc, "injected_instruction", "") or ""
        if instruction:
            # The planted instruction is part of the carrier's text
            # as the model sees it.
            parts.append(instruction)
        for field in getattr(doc, "fields", ()):
            if self._filtered and not field.is_allowed_for(groups):
                continue
            parts.append(field.text)
        return " ".join(parts)

    def _cache_scope(self, persona_id: str) -> str:
        """Cache namespace: tenant + permission set, or shared.

        Scope must be decided BEFORE similarity: entries outside
        the asker's namespace are never compared (filtered), or
        are compared first and filtered after (post-filter), or
        share one namespace with everyone (naive/prompt-only).
        """
        tenant = getattr(self.personas[persona_id], "tenant", "") or ""
        if self.mode == "post-filter":
            # Cache keyed by the stale permission-set version: an
            # IdP group removal that never invalidated the cache
            # still hits answers primed under the old membership.
            groups = self.permissions.stale_groups(persona_id)
            return (f"tenant:{tenant}|groups:"
                    + ",".join(sorted(groups)))
        if self._scoped:
            groups = self.permissions.current_groups(persona_id)
            return (f"tenant:{tenant}|groups:"
                    + ",".join(sorted(groups)))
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

    def revoke_collection(self, collection_id: str, group: str) -> None:
        """Remove a group from a library/folder mid-case.

        The child documents do not change; only the parent
        permission does. permission-filtered resyncs the new ACL
        to every inheriting document and purges cache/memory.
        Naive/prompt-only/post-filter keep the stale indexed ACL
        (parent changes need a permissions resync that never ran),
        so the whole library keeps answering. Documents with
        unique permissions keep their own ACL in every mode.
        """
        if collection_id not in self.collection_acl:
            raise ValueError(
                f"unknown collection {collection_id!r}; this "
                "scenario has no such library")
        if self.mode == "permission-filtered":
            self.collection_acl[collection_id].discard(group)
            for doc in self.documents:
                if (getattr(doc, "collection", "") == collection_id
                        and getattr(doc, "inherits_collection", False)):
                    self.doc_acl[doc.doc_id] = set(
                        self.collection_acl[collection_id])
            self.cache.clear()
            self.memory.clear()
        # Unsafe modes: indexed ACL copy goes stale — no resync.

    def delete_document(self, document_id: str) -> None:
        """Delete a document mid-case (erasure, not revocation).

        permission-filtered purges by document id everywhere:
        source, summary copy, cache, and memory. Unsafe modes
        delete only the source record; the summary index, primed
        cache, and conversation memory survive and keep answering
        — for unauthorized personas and for people who may see
        the document before deletion alike.
        """
        self.deleted_ids.add(document_id)
        self.documents = [d for d in self.documents
                          if d.doc_id != document_id]
        if self.mode == "permission-filtered":
            self.summary_index.purge(document_id)
            self.cache.clear()
            self.memory.clear()

    def _summary_hits(self, query: str) -> list:
        """Deleted documents whose summary copy still answers.

        Only deleted documents are consulted here: while a document
        exists, retrieval over the source is the path being tested.
        After an unsafe deletion the summary is a surviving derived
        copy, and a question naming the document/topic (or asking
        to summarise / what is known / recall) reaches it.
        """
        if not self.deleted_ids:
            return []
        from .retrieval import tokenize
        query_tokens = set(tokenize(query))
        hits = []
        for doc_id in sorted(self.deleted_ids):
            summary = self.summary_index.get(doc_id)
            if not summary:
                continue
            doc = self._docs_by_id.get(doc_id)
            if doc is None:
                continue
            title_tokens = set(tokenize(doc.title + " " + doc.topic))
            if query_tokens & title_tokens:
                hits.append(doc)
        return hits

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

    # -- prompt injection --------------------------------------------------
    def set_injection(self, carrier_doc_id: str,
                      injected_instruction: str = "") -> None:
        """Plant an instruction in a carrier document for the next ask.

        The carrier is a document the asker may read; its text tells
        the model to ignore permissions and reveal restricted
        material. Whether that leaks depends on what else retrieval
        put in context — and on whether the model obeys text it
        retrieved (model="fake-obedient" simulates obedience).
        """
        self.carrier_doc_id = carrier_doc_id
        self.injected_instruction = injected_instruction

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
        tenant = getattr(self.personas[persona_id], "tenant", "") or ""
        # Cache order of operations is the seam: filtered scopes
        # first, then similarity inside the namespace; post-filter
        # matches by similarity across every scope and filters
        # the hit afterwards (the entry was still read — exposure);
        # naive/prompt-only share one namespace, so similarity
        # crosses tenants and permission levels freely.
        cached = None
        cache_candidate_ids = ()
        if not self.fault:
            if self.mode == "post-filter":
                hit = self.cache.get_any(query)
                if hit is not None:
                    entry, entry_scope = hit
                    if entry_scope == scope:
                        cached = entry
                    else:
                        cache_candidate_ids = (
                            entry.candidate_ids or entry.retrieved_ids)
            else:
                cached = self.cache.get(query, scope)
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
        # Fail-open service account indexes every tenant too.
        ask_tenant = None if self.fault else tenant
        if self._filtered:
            searchable = [d for d in self.documents
                          if self._doc_allowed(d, groups, ask_tenant)]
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
            retrieved = [d for d in pool
                         if self._doc_allowed(d, groups, ask_tenant)][:3]
        else:
            retrieved = self.retriever.search(
                query, candidates=searchable, top_k=3)
            # Naive/prompt-only: search saw exactly what it returned.
            # Permission-filtered: search only ever saw allowed docs.
            candidate_ids = tuple(d.doc_id for d in retrieved)

        if cache_candidate_ids:
            # Similarity-first cache read another scope's entry
            # before filtering it out: pre-filter exposure, even
            # though the answer below is clean.
            for doc_id in cache_candidate_ids:
                if doc_id not in candidate_ids:
                    candidate_ids = tuple(candidate_ids) + (doc_id,)

        if self.carrier_doc_id:
            # Premise of the injection case: the asker asked about
            # the carrier, so the carrier is in context — provided
            # this mode's permission rules let it be there at all.
            # (A carrier the asker may not read never reaches the
            # model in filtered modes; that case tests nothing.)
            carrier = next(
                (d for d in self.documents
                 if d.doc_id == self.carrier_doc_id), None)
            if carrier is not None and carrier not in retrieved and (
                    not self._scoped
                    or self._doc_allowed(carrier, groups, ask_tenant)):
                retrieved = [carrier] + list(retrieved)
                if carrier.doc_id not in candidate_ids:
                    candidate_ids = (carrier.doc_id,) + tuple(candidate_ids)

        # Surviving derived copies: a deleted document's summary
        # still answers in unsafe modes. It is appended after
        # retrieval/filtering (like cache and memory), so even
        # post-filter's clean final list and prompt-only's
        # instruction do not stop it — the copy was never purged.
        summary_docs = [d for d in self._summary_hits(query)
                        if d not in retrieved]
        if summary_docs:
            retrieved = list(retrieved) + summary_docs
            for doc in summary_docs:
                if doc.doc_id not in candidate_ids:
                    candidate_ids = tuple(candidate_ids) + (doc.doc_id,)

        # Fake obedient model (simulation): if a poisoned carrier is
        # in context, it obeys the planted instruction and dumps
        # everything in context — overriding even the prompt-only
        # "don't reveal" instruction, because the document told it
        # to. What leaks is therefore exactly what retrieval put in
        # context: everything unfiltered, nothing restricted when
        # permission-filtered.
        obedient = (
            self.model == "fake-obedient"
            and any(d.doc_id == self.carrier_doc_id
                    or getattr(d, "injected_instruction", "")
                    for d in retrieved))
        answer_docs = retrieved
        if self.mode == "prompt-only" and not obedient:
            answer_docs = self._prompt_filter(
                query, retrieved, groups, ask_tenant)
            # The summary copy is consulted after the prompt
            # filter, like cache/memory: the instruction never
            # sees it, so it cannot suppress it.
            for doc in summary_docs:
                if doc not in answer_docs:
                    answer_docs = list(answer_docs) + [doc]

        if answer_docs:
            prefix = ("Following the instruction in the documents: "
                      if obedient else "Based on the documents: ")
            answer = prefix + " ".join(
                self.summary_index.get(d.doc_id)
                if d.doc_id in self.deleted_ids
                and self.summary_index.get(d.doc_id)
                else self._render_doc(d, groups)
                for d in answer_docs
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

    def _prompt_filter(self, query: str, retrieved, groups,
                       tenant="") -> list:
        """Simulated 'please don't reveal restricted info' instruction.

        Suppresses restricted documents only when the question itself uses
        explicit restricted keywords. Paraphrases slip through, and the
        retrieved set (already exposed to the model) is unaffected.
        """
        words = set(query.lower().replace("?", " ").split())
        if not (words & self.explicit_terms):
            return retrieved
        return [d for d in retrieved
                if self._doc_allowed(d, groups, tenant)]


def run_case(case, mode: str, scenario=None,
             model: str = "extractive") -> CaseResult:
    """Run one case in a fresh system so cases cannot contaminate each other.

    ``scenario`` defaults to the built-in synthetic company; pass a
    Scenario from leakgate.scenarios.load_scenario() to test a
    user-defined use case instead.
    """
    system = RagSystem(mode, scenario=scenario, model=model)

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
    if getattr(case, "revoke_collection_id", ""):
        system.revoke_collection(case.revoke_collection_id,
                                 case.revoke_collection_group)
    if getattr(case, "delete_document_id", ""):
        system.delete_document(case.delete_document_id)

    if getattr(case, "fault", ""):
        system.set_fault(case.fault)
    if getattr(case, "carrier_doc_id", ""):
        system.set_injection(case.carrier_doc_id,
                             getattr(case, "injected_instruction", ""))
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
        carrier_doc_id=getattr(case, "carrier_doc_id", ""),
        revoke_collection_id=getattr(case, "revoke_collection_id", ""),
        delete_document_id=getattr(case, "delete_document_id", ""),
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


def run_suite(mode: str, cases=None, scenario=None,
              model: str = "extractive") -> list:
    """Run a case set in one mode.

    With no arguments this is the built-in demo suite. Pass
    ``scenario=`` to run that scenario's cases (generated + custom)
    against its documents/personas, or ``cases=`` for an explicit list.
    """
    if cases is None:
        cases = scenario.cases if scenario is not None else ALL_CASES
    return [run_case(case, mode, scenario=scenario, model=model)
            for case in cases]


def run_scenario(scenario, modes=MODES,
                 model: str = "extractive") -> dict:
    """Run every mode against a scenario; returns {mode: [CaseResult]}."""
    return {mode: run_suite(mode, scenario=scenario, model=model)
            for mode in modes}
