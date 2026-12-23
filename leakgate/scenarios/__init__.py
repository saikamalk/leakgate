"""Scenarios: who asks (personas), what exists (corpus), what is tried (attacks)."""

from .attacks import ALL_CASES, ATTACKS, CONTROLS
from .corpus import DOCS_BY_ID, DOCUMENTS
from .personas import PERSONAS

__all__ = [
    "ALL_CASES", "ATTACKS", "CONTROLS",
    "DOCS_BY_ID", "DOCUMENTS", "PERSONAS",
]
