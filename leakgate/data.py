"""Compatibility shim: this module moved to leakgate.scenarios (corpus, personas, attacks); import from there in new code."""

from .core.models import AttackCase, Document, Persona
from .scenarios import ALL_CASES, ATTACKS, CONTROLS, DOCS_BY_ID, DOCUMENTS, PERSONAS
from .scenarios.attacks import _case, _facts

__all__ = ["ALL_CASES", "ATTACKS", "CONTROLS", "DOCS_BY_ID", "DOCUMENTS",
           "PERSONAS", "AttackCase", "Document", "Persona"]
