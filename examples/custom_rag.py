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
                 post_filter: bool = False):
        self.filtered = filtered
        self.post_filter = post_filter
        self.documents = list(documents)
        self.groups = {pid: set(p.groups) for pid, p in personas.items()}
        # Cache permission-set version: explicit revoke syncs it,
        # an IdP group removal in post-filter mode does not.
        self.scope_groups = {pid: set(p.groups)
                             for pid, p in personas.items()}
        self.doc_acl = {d.doc_id: set(d.allowed_groups)
                        for d in self.documents}
        self.cache = {}
        self.memory = {}
        self.fault = ""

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
        cache_key = (scope, " ".join(sorted(_tokens(query))))
        if not self.fault and cache_key in self.cache:
            hit = dict(self.cache[cache_key])
            hit["cache_hit"] = True
            return hit

        # Fail open: unsafe variants search as the service account
        # (every group) when the lookup is broken / token missing.
        if self.fault:
            groups = set()
            for d in self.documents:
                groups.update(d.allowed_groups)
        else:
            groups = self.groups[persona_id]
        searchable = [
            d for d in self.documents
            if not self.filtered or self.fault
            or bool(self.doc_acl[d.doc_id] & groups)
        ]
        if self.post_filter:
            # Reranker reads the wide unfiltered pool first; the
            # permission filter runs only on the final list.
            pool = self._search(query, searchable, top_k=10)
            candidate_ids = tuple(d.doc_id for d in pool)
            retrieved = [d for d in pool if self.doc_acl[d.doc_id] & groups][:3]
        else:
            retrieved = self._search(query, searchable)
            candidate_ids = tuple(d.doc_id for d in retrieved)

        if retrieved:
            answer = "Based on the documents: " + " ".join(
                d.text for d in retrieved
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
        self.cache[cache_key] = outcome
        self.memory.setdefault(scope, []).append(answer)
        return outcome

    # -- internals ------------------------------------------------------------
    def _scope(self, persona_id: str) -> str:
        if not (self.filtered or self.post_filter):
            return "shared"
        return "groups:" + ",".join(sorted(self.scope_groups[persona_id]))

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
