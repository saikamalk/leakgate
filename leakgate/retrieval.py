"""Compatibility shim: this module moved to leakgate.system.retrieval; import from there in new code."""

from .system.retrieval import STOPWORDS, SYNONYMS, BM25Retriever, tokenize

__all__ = ["BM25Retriever", "tokenize", "STOPWORDS", "SYNONYMS"]
