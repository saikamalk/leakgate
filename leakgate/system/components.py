"""The three seams where real RAG systems leak even with good retrieval:
semantic cache, conversation memory, and permission revocation.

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

    Shared scope (``"shared"``): an answer produced for HR can be served
    to an intern who asks a similar question. Scoped keys (persona groups)
    keep each audience's answers separate.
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
