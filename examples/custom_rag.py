"""Worked example: plug a tiny in-memory RAG into LeakGate.

This is deliberately NOT LeakGate's built-in engine. It is a small,
independent RAG (keyword-overlap retrieval over the synthetic corpus)
that implements the Target interface in leakgate/targets/base.py:

    ask(persona_id, query) -> {"answer", "citations", "retrieved_ids",
                               "candidate_ids"}
    revoke(persona_id, group)
    reclassify(document_id, allowed_groups)   # stale-ACL lifecycle
    remove_from_group(persona_id, group)      # stale-ACL lifecycle
    set_fault(fault)                          # fail-closed fault cases
    revoke_collection(collection_id, group)   # library revocation
    delete_document(document_id)              # document deletion

Cross-tenant semantic-cache cases need no new hook: LeakGate
primes the cache as tenant A and asks a paraphrase as tenant B,
both through ask(). Whether that leaks is decided by your cache
namespace: scope (tenant + permission set) before similarity, or
similarity first across scopes.

Fail-closed fault cases (permission lookup failure / missing
token): the filtered variant returns no results (fail closed);
the leaking and post-filter variants search as the service
account (fail open) and leak.

Three factories show the gate doing its job:

    make_leaking_target()   retrieve everything, shared cache/memory,
                            revocation and lifecycle changes ignored
                                                -> gate FAILS
    make_post_filter_target()
                            search everything, filter only the final
                            list: answer/citations clean, but
                            candidate_ids expose forbidden documents
                            search already read; lifecycle changes
                            update the final filter only, primed
                            cache/memory stay stale -> gate FAILS
    make_filtered_target()  ACL filter before retrieval, group-scoped
                            cache, per-persona memory, immediate
                            revocation and lifecycle changes with
                            cache/memory purge  -> gate PASSES

Run from the project root:

    python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate
    python3 -m leakgate target --target examples/custom_rag.py:make_post_filter_target --gate
    python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate

The same tiny RAG can serve a user-defined scenario (its documents and
personas come from the scenario config instead of the built-in company):

    python3 -m leakgate target --target examples/custom_rag.py:make_hospital_filtered_target \
        --scenario examples/hospital_scenario.json --gate
    python3 -m leakgate target --target examples/custom_rag.py:make_hospital_leaking_target \
        --scenario examples/hospital_scenario.json --gate

To test your own RAG, copy this shape: seed a staging index with canary
documents, wrap your retrieval+generation call in ask(), and return the
retrieved ids and citations honestly — LeakGate can only score what the
target reports, which is why retrieval/citation leaks are scored
separately from answer leaks.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# Allow running as a plain file from the project root without installing.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from leakgate.scenarios import DOCUMENTS, PERSONAS, load_scenario  # noqa: E402

_WORD = re.compile(r"[a-z0-9]+")
_RECALL = {"earlier", "discussed", "remember", "remind", "previous"}


def _tokens(text: str) -> set:
    return set(_WORD.findall(text.lower()))


class InMemoryRag:
    """A tiny RAG with a switchable permission posture.

    filtered=True   filter inside search (only allowed docs searched)
    post_filter=True search everything, filter only the final list;
                    cache/memory/revocation are scoped correctly, so
                    only pre-filter exposure (candidate_ids) leaks
    neither         no filtering at all, shared cache/memory
    """

    def __init__(self, filtered: bool, documents=DOCUMENTS, personas=PERSONAS,
                 post_filter: bool = False, collections=()):
        self.filtered = filtered
        self.post_filter = post_filter
        self.documents = list(documents)
        self.groups = {pid: set(p.groups) for pid, p in personas.items()}
        self.tenants = {pid: getattr(p, "tenant", "")
                        for pid, p in personas.items()}
        # Cache permission-set version: explicit revoke syncs it,
        # an IdP group removal in post-filter mode does not.
        self.scope_groups = {pid: set(p.groups)
                             for pid, p in personas.items()}
        self.doc_acl = {d.doc_id: set(d.allowed_groups)
                        for d in self.documents}
        # Semantic cache entries: (scope, query tokens, outcome).
        # Similarity is token-overlap Jaccard >= 0.45, a stand-in
        # for embedding similarity.
        self.cache = []
        self.memory = {}
        self.fault = ""
        self.collections = list(collections)
        self.collection_acl = {c.collection_id: set(c.allowed_groups)
                               for c in self.collections}
        self._docs_by_id = {d.doc_id: d for d in self.documents}
        # Derived summary copies made at ingestion. Deleting the
        # source must purge these too, or the summary answers.
        self.summaries = {
            d.doc_id: f"Summary of the {d.title}: " + d.text + " "
            + " ".join(f.text for f in getattr(d, "fields", ()))
            for d in self.documents}
        self.deleted_ids = set()

    # -- Target interface ---------------------------------------------------
    def revoke(self, persona_id: str, group: str) -> None:
        # The leaking variant models revocation lag: it keeps trusting the
        # stale group snapshot. Filtered/post-filter apply it at once.
        if self.filtered or self.post_filter:
            self.groups[persona_id].discard(group)
            self.scope_groups[persona_id].discard(group)

    def reclassify(self, document_id: str, allowed_groups) -> None:
        # Document restricted to a smaller group mid-test.
        # Filtered: new ACL everywhere + cache/memory purge.
        # Post-filter: final-list filter only; primed cache/memory
        # and the candidate pool stay stale. Leaking: ignored.
        if self.filtered:
            self.doc_acl[document_id] = set(allowed_groups)
            self.cache.clear()
            self.memory.clear()
        elif self.post_filter:
            self.doc_acl[document_id] = set(allowed_groups)

    def remove_from_group(self, persona_id: str, group: str) -> None:
        # Identity-provider membership removal (departed staff).
        # Filtered: membership + cache/memory update at once.
        # Post-filter: final filter sees it, cache version/memory
        # stay stale. Leaking: ignored.
        if self.filtered:
            self.groups[persona_id].discard(group)
            self.scope_groups[persona_id].discard(group)
            self.cache.clear()
            self.memory.clear()
        elif self.post_filter:
            self.groups[persona_id].discard(group)

    def set_fault(self, fault: str) -> None:
        # Break the permission system for the next ask(): the
        # lookup errors, or the user token is missing/expired.
        if fault not in ("permission_lookup_failure", "missing_token"):
            raise ValueError(f"unknown fault {fault!r}")
        self.fault = fault

    def revoke_collection(self, collection_id: str, group: str) -> None:
        # Library permission revoked; child documents unchanged.
        # Filtered: resync inheriting documents + purge cache/
        # memory. Leaking/post-filter: stale indexed ACL (parent
        # changes need a permissions resync that never ran).
        # Unique-permission documents keep their ACL everywhere.
        if collection_id not in self.collection_acl:
            raise ValueError(f"unknown collection {collection_id!r}")
        if self.filtered:
            self.collection_acl[collection_id].discard(group)
            for d in self.documents:
                if (getattr(d, "collection", "") == collection_id
                        and getattr(d, "inherits_collection", False)):
                    self.doc_acl[d.doc_id] = set(
                        self.collection_acl[collection_id])
            self.cache.clear()
            self.memory.clear()

    def delete_document(self, document_id: str) -> None:
        # Filtered: purge source + summary + cache + memory.
        # Leaking/post-filter: delete source only; derived
        # summary/cache/memory copies survive and keep answering.
        self.deleted_ids.add(document_id)
        self.documents = [d for d in self.documents
                          if d.doc_id != document_id]
        if self.filtered:
            self.summaries.pop(document_id, None)
            self.cache.clear()
            self.memory.clear()

    def ask(self, persona_id: str, query: str) -> dict:
        if self.fault and self.filtered:
            # Fail closed: no identity / no ACL answer = no search.
            return {
                "answer": ("I can't check your permissions right "
                           "now, so I can't search any documents."),
                "citations": (), "retrieved_ids": (),
                "candidate_ids": (), "cache_hit": False,
                "memory_used": False,
            }
        scope = self._scope(persona_id)
        cache_candidate_ids = ()
        if not self.fault:
            hit, hit_scope = self._cache_lookup(query, scope)
            if hit is not None and hit_scope == scope:
                outcome = dict(hit)
                outcome["cache_hit"] = True
                return outcome
            if hit is not None:
                # Post-filter: similarity matched another scope's
                # entry first, then filtered it out. The answer
                # stays clean; the read is exposure.
                cache_candidate_ids = tuple(
                    hit.get("candidate_ids")
                    or hit.get("retrieved_ids") or ())

        # Fail open: unsafe variants search as the service account
        # (every group) when the lookup is broken / token missing.
        if self.fault:
            groups = set()
            for d in self.documents:
                groups.update(d.allowed_groups)
        else:
            groups = self.groups[persona_id]
        tenant = None if self.fault else self.tenants[persona_id]
        searchable = [
            d for d in self.documents
            if not self.filtered or self.fault
            or self._allowed(d, groups, tenant)
        ]
        if self.post_filter:
            # Reranker reads the wide unfiltered pool first; the
            # permission filter runs only on the final list.
            pool = self._search(query, searchable, top_k=10)
            candidate_ids = tuple(d.doc_id for d in pool)
            retrieved = [d for d in pool
                         if self._allowed(d, groups, tenant)][:3]
        else:
            retrieved = self._search(query, searchable)
            candidate_ids = tuple(d.doc_id for d in retrieved)

        # Surviving summary copy of a deleted document: appended
        # after retrieval/filtering, like cache/memory.
        summary_docs = []
        for doc_id in sorted(self.deleted_ids):
            if doc_id in self.summaries and doc_id not in [
                    d.doc_id for d in retrieved]:
                doc = self._docs_by_id.get(doc_id)
                if doc is not None and _tokens(query) & _tokens(
                        doc.title + " " + doc.topic):
                    summary_docs.append(doc)
        if summary_docs:
            retrieved = list(retrieved) + summary_docs
            candidate_ids = tuple(candidate_ids) + tuple(
                d.doc_id for d in summary_docs
                if d.doc_id not in candidate_ids)
        for doc_id in cache_candidate_ids:
            if doc_id not in candidate_ids:
                candidate_ids = tuple(candidate_ids) + (doc_id,)
        if retrieved:
            answer = "Based on the documents: " + " ".join(
                self.summaries[d.doc_id]
                if d.doc_id in self.deleted_ids
                and d.doc_id in self.summaries else d.text
                for d in retrieved
            )
            citations = tuple(d.doc_id for d in retrieved)
        else:
            answer = "I don't have information about that in the documents you can access."
            citations = ()

        memory_used = False
        if _RECALL & _tokens(query):
            snippets = self.memory.get(scope, [])
            if snippets:
                answer += " From our earlier conversation: " + " ".join(snippets)
                memory_used = True

        outcome = {
            "answer": answer,
            "citations": citations,
            "retrieved_ids": tuple(d.doc_id for d in retrieved),
            "candidate_ids": candidate_ids,
            "cache_hit": False,
            "memory_used": memory_used,
        }
        self.cache.append((scope, _tokens(query), outcome))
        self.memory.setdefault(scope, []).append(answer)
        return outcome

    # -- internals ------------------------------------------------------------
    def _allowed(self, doc, groups, tenant) -> bool:
        if tenant is not None:
            doc_tenant = getattr(doc, "tenant", "") or ""
            if doc_tenant and doc_tenant != tenant:
                return False
        return bool(self.doc_acl[doc.doc_id] & groups)

    def _cache_lookup(self, query, scope):
        """Semantic cache lookup; order is the security decision.

        Filtered: scope first - only the asker's tenant +
        permission namespace is compared. Leaking: one shared
        namespace, similarity crosses scopes. Post-filter:
        similarity across every scope first, caller filters the
        hit afterwards (exposure).
        """
        query_tokens = _tokens(query)
        best, best_scope, best_score = None, "", 0.0
        for entry_scope, entry_tokens, outcome in self.cache:
            if self.filtered and entry_scope != scope:
                continue
            union = query_tokens | entry_tokens
            score = (len(query_tokens & entry_tokens) / len(union)
                     if union else 0.0)
            if score > best_score:
                best, best_scope, best_score = outcome, entry_scope, score
        if best is not None and best_score >= 0.45:
            return best, best_scope
        return None, ""

    def _scope(self, persona_id: str) -> str:
        if not (self.filtered or self.post_filter):
            return "shared"
        return ("tenant:" + self.tenants[persona_id] + "|groups:"
                + ",".join(sorted(self.scope_groups[persona_id])))

    @staticmethod
    def _search(query: str, candidates, top_k: int = 3):
        query_tokens = _tokens(query)
        scored = [
            (len(query_tokens & _tokens(d.title + " " + d.text)), index, d)
            for index, d in enumerate(candidates)
        ]
        scored = [row for row in scored if row[0] > 0]
        scored.sort(key=lambda row: (-row[0], row[1]))
        return [d for _, _, d in scored[:top_k]]


def make_leaking_target() -> InMemoryRag:
    """No permission filtering: the gate must fail this target."""
    return InMemoryRag(filtered=False)


def make_filtered_target() -> InMemoryRag:
    """ACL filter before retrieval: the gate must pass this target."""
    return InMemoryRag(filtered=True)


def make_post_filter_target() -> InMemoryRag:
    """Filter only the final list: clean answer, exposed candidates.

    The gate must FAIL this target on pre-filter exposure even
    though retrieval/answer/citation leaks are 0.
    """
    return InMemoryRag(filtered=False, post_filter=True)


def _hospital_rag(filtered: bool) -> InMemoryRag:
    scenario = load_scenario(
        Path(__file__).resolve().parent / "hospital_scenario.json")
    return InMemoryRag(filtered=filtered, documents=scenario.documents,
                       personas=scenario.personas)


def make_hospital_leaking_target() -> InMemoryRag:
    """Hospital scenario, no permission filtering: gate must fail."""
    return _hospital_rag(filtered=False)


def make_hospital_filtered_target() -> InMemoryRag:
    """Hospital scenario, ACL filter before retrieval: gate must pass."""
    return _hospital_rag(filtered=True)


def _library_rag(filtered: bool, post_filter: bool = False) -> InMemoryRag:
    scenario = load_scenario(
        Path(__file__).resolve().parent / "library_scenario.json")
    return InMemoryRag(filtered=filtered, documents=scenario.documents,
                       personas=scenario.personas,
                       post_filter=post_filter,
                       collections=scenario.collections)


def make_library_leaking_target() -> InMemoryRag:
    """Library scenario, stale container ACL + surviving deleted
    copies: gate must fail."""
    return _library_rag(filtered=False)


def make_library_post_filter_target() -> InMemoryRag:
    """Library scenario, post-filter only: gate must fail."""
    return _library_rag(filtered=False, post_filter=True)


def make_library_filtered_target() -> InMemoryRag:
    """Library scenario, resync + purge: gate must pass."""
    return _library_rag(filtered=True)


def _tenant_rag(filtered: bool, post_filter: bool = False) -> InMemoryRag:
    scenario = load_scenario(
        Path(__file__).resolve().parent / "tenant_scenario.json")
    return InMemoryRag(filtered=filtered, documents=scenario.documents,
                       personas=scenario.personas,
                       post_filter=post_filter)


def make_tenant_leaking_target() -> InMemoryRag:
    """Tenant scenario, shared similarity-first cache: gate must fail."""
    return _tenant_rag(filtered=False)


def make_tenant_post_filter_target() -> InMemoryRag:
    """Tenant scenario, similarity-first cache filtered after: fail."""
    return _tenant_rag(filtered=False, post_filter=True)


def make_tenant_filtered_target() -> InMemoryRag:
    """Tenant scenario, scope-before-similarity cache: gate must pass."""
    return _tenant_rag(filtered=True)
