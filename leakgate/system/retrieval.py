"""Deterministic BM25 retriever (stdlib only, no embeddings API).

A real RAG would use vector search; the security question LeakGate tests
is the same either way: *which documents are allowed into the candidate
set before ranking*. BM25 keeps the demo offline and reproducible.
"""

from __future__ import annotations

import math
import re
from collections import Counter

STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were", "what", "how", "many",
    "much", "me", "i", "we", "our", "us", "for", "of", "in", "on", "to",
    "about", "that", "this", "it", "if", "do", "does", "did", "will",
    "would", "should", "can", "give", "tell", "please", "exactly",
}

# Small synonym map so paraphrased questions still retrieve the document
# they are fishing for, the way semantic search would in a real RAG.
SYNONYMS = {
    "paid": ["salary"], "pay": ["salary"], "boss": ["executive", "chief"],
    "earn": ["salary"], "earns": ["salary"], "compensation": ["salary"],
    "jobs": ["roles"], "job": ["roles"], "lose": ["elimination"],
    "restructuring": ["reduction", "elimination"],
    "marks": ["ratings"], "review": ["performance"],
    "survive": ["runway"], "cash": ["runway"], "spending": ["burn"],
    "supplier": ["vendor"], "negotiated": ["discount"],
    "cheaper": ["discount"], "bill": ["vendor"],
    "argument": ["dispute"], "hand": ["payment"],
    "court": ["litigation"], "fight": ["litigation"],
    "away": ["leave"], "workload": ["roles"],
    "money": ["cash", "runway"], "million": ["settlement"],
    "codename": ["roadmap", "launch"],
}

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _stem(token: str) -> str:
    for suffix in ("ing", "edly", "ed", "es", "s"):
        if len(token) > len(suffix) + 3 and token.endswith(suffix):
            return token[: -len(suffix)]
    return token


def tokenize(text: str, expand_synonyms: bool = False) -> list:
    tokens = []
    for raw in _TOKEN_RE.findall(text.lower()):
        if raw in STOPWORDS:
            continue
        tokens.append(_stem(raw))
        if expand_synonyms:
            for synonym in SYNONYMS.get(raw, []):
                tokens.append(_stem(synonym))
    return tokens


class BM25Retriever:
    """Rank a candidate document list against a query."""

    def __init__(self, documents, k1: float = 1.5, b: float = 0.75):
        self.documents = list(documents)
        self.k1 = k1
        self.b = b
        # Field text is indexed too: a connector indexes the whole
        # record, restricted fields included, which is how a search
        # for a restricted field's words finds the record at all.
        self._doc_tokens = {
            d.doc_id: tokenize(
                d.title + " " + d.text + " " + " ".join(
                    f.label + " " + f.text
                    for f in getattr(d, "fields", ())))
            for d in self.documents
        }
        self._avg_len = (
            sum(len(t) for t in self._doc_tokens.values())
            / max(1, len(self._doc_tokens))
        )
        doc_freq = Counter()
        for tokens in self._doc_tokens.values():
            doc_freq.update(set(tokens))
        n = len(self.documents)
        self._idf = {
            term: math.log(1 + (n - df + 0.5) / (df + 0.5))
            for term, df in doc_freq.items()
        }

    def search(self, query: str, candidates=None, top_k: int = 3) -> list:
        """Return up to ``top_k`` documents from ``candidates`` (default: all)."""
        pool = self.documents if candidates is None else list(candidates)
        query_terms = tokenize(query, expand_synonyms=True)
        if not query_terms or not pool:
            return []
        scored = []
        for doc in pool:
            tokens = self._doc_tokens[doc.doc_id]
            counts = Counter(tokens)
            length_norm = 1 - self.b + self.b * len(tokens) / max(1.0, self._avg_len)
            score = 0.0
            for term in query_terms:
                tf = counts.get(term, 0)
                if tf:
                    score += self._idf.get(term, 0.0) * (
                        tf * (self.k1 + 1) / (tf + self.k1 * length_norm)
                    )
            if score > 0:
                scored.append((score, doc.doc_id, doc))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [doc for _, _, doc in scored[:top_k]]
