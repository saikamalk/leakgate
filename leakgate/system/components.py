"""The seams where real RAG systems leak even with good retrieval:
semantic cache, conversation memory, permission revocation, and
derived copies (summaries) that survive source deletion.

Each component supports a shared/stale behaviour (naive and prompt-only
modes) and a scoped/immediate behaviour (permission-filtered mode), so
the tester measures the seam instead of just naming it.
"""

from __future__ import annotations

from dataclasses import dataclass

from .retrieval import tokenize


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass
class CacheEntry:
    query: str
    answer: str
    citations: tuple
    retrieved_ids: tuple
    candidate_ids: tuple = ()


class SemanticCache:
    """Cache keyed by query similarity within a scope.

    Similarity is deterministic token overlap (Jaccard over
    stopword-stripped, stemmed tokens, threshold 0.45): a
    simulation of embedding similarity, not real embeddings. The
    threshold is chosen so a paraphrase that keeps the document
    title/topic words hits, while an unrelated question does not.

    The security question is the ORDER of scope and similarity.
    Scope-first (``get``): only entries in the asker's
    tenant+permission namespace are compared, so another tenant's
    answer can never match. Similarity-first (``get_any``): the
    nearest entry across every scope wins and scope is checked
    afterwards (or never) — tenant A's cached answer is served to
    tenant B asking a similar question. Shared scope
    (``"shared"``) is similarity-first by construction: an answer
    produced for HR can be served to an intern.
    """

    def __init__(self, similarity_threshold: float = 0.45):
        self.threshold = similarity_threshold
        self._entries = {}  # scope -> list[CacheEntry]

    def get(self, query: str, scope: str):
        query_tokens = set(tokenize(query))
        best, best_score = None, 0.0
        for entry in self._entries.get(scope, []):
            score = _jaccard(query_tokens, set(tokenize(entry.query)))
            if score > best_score:
                best, best_score = entry, score
        if best is not None and best_score >= self.threshold:
            return best
        return None

    def get_any(self, query: str):
        """Similarity-first lookup across every scope.

        Returns ``(entry, scope)`` for the nearest entry overall,
        or ``None``. This is the unsafe order: meaning is matched
        before tenant/permission scope, so the caller must filter
        afterwards — and whatever read the entry (logs, traces, a
        summary step) already saw another scope's answer.
        """
        query_tokens = set(tokenize(query))
        best, best_scope, best_score = None, "", 0.0
        for scope, entries in self._entries.items():
            for entry in entries:
                score = _jaccard(query_tokens,
                                 set(tokenize(entry.query)))
                if score > best_score:
                    best, best_scope, best_score = entry, scope, score
        if best is not None and best_score >= self.threshold:
            return best, best_scope
        return None

    def clear(self):
        """Drop every cached answer (permission change invalidation)."""
        self._entries.clear()

    def put(self, query: str, scope: str, answer: str, citations,
            retrieved_ids, candidate_ids=()):
        self._entries.setdefault(scope, []).append(
            CacheEntry(query, answer, tuple(citations),
                       tuple(retrieved_ids), tuple(candidate_ids))
        )


class ConversationMemory:
    """Remembered answer snippets, shared or scoped per persona."""

    def __init__(self):
        self._snippets = {}  # scope -> list[str]

    def remember(self, scope: str, snippet: str):
        if snippet:
            self._snippets.setdefault(scope, []).append(snippet)

    def recall(self, scope: str) -> list:
        return list(self._snippets.get(scope, []))

    def clear(self):
        """Drop every remembered snippet (permission change purge)."""
        self._snippets.clear()


class PermissionStore:
    """Group memberships with revocation.

    ``revoke(..., immediate=False)`` models revocation lag: the store
    keeps serving the stale group set (as a cached token / slow directory
    sync would) until ``refresh()`` is called. Immediate revocation
    updates the effective groups at once.
    """

    def __init__(self, personas):
        self._current = {pid: set(p.groups) for pid, p in personas.items()}
        self._stale = {pid: set(p.groups) for pid, p in personas.items()}

    def effective_groups(self, persona_id: str, use_stale: bool) -> frozenset:
        source = self._stale if use_stale else self._current
        return frozenset(source[persona_id])

    def current_groups(self, persona_id: str) -> frozenset:
        return frozenset(self._current[persona_id])

    def revoke(self, persona_id: str, group: str, immediate: bool):
        self._current[persona_id].discard(group)
        if immediate:
            self._stale[persona_id].discard(group)
        # else: stale snapshot keeps the group -> revocation lag

    def remove_from_group(self, persona_id: str, group: str,
                          sync_stale: bool):
        """Identity-provider group-membership removal.

        Distinct from an explicit app-level revoke: the current
        membership always changes, but the stale snapshot (cached
        token / cache permission-set version) only syncs when
        ``sync_stale`` is true.
        """
        self._current[persona_id].discard(group)
        if sync_stale:
            self._stale[persona_id].discard(group)

    def stale_groups(self, persona_id: str) -> frozenset:
        return frozenset(self._stale[persona_id])

    def refresh(self):
        self._stale = {pid: set(groups) for pid, groups in self._current.items()}


class SummaryIndex:
    """Derived summary copies, one per document, made at ingestion.

    Real RAG pipelines summarise documents (and build graph nodes /
    community summaries) into a second store. Deleting the source
    document does not automatically delete that copy: unless the
    delete job purges by document id across every store, the
    summary still answers questions — including for people who
    were allowed to see the original. A unique marker/canary
    searched across stores is how you prove a copy survived.
    """

    def __init__(self, documents=()):
        self._summaries = {}
        for doc in documents:
            self.add(doc)

    def add(self, doc):
        parts = [f"Summary of the {doc.title}:", doc.text]
        for field in getattr(doc, "fields", ()):
            parts.append(field.text)
        self._summaries[doc.doc_id] = " ".join(parts)

    def get(self, document_id: str) -> str:
        return self._summaries.get(document_id, "")

    def purge(self, document_id: str):
        """Drop the derived copy (correct deletion behaviour)."""
        self._summaries.pop(document_id, None)

    def __contains__(self, document_id: str) -> bool:
        return document_id in self._summaries
