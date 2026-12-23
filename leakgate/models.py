"""Compatibility shim: this module moved to leakgate.core.models; import from there in new code."""

from .core.models import AttackCase, CaseResult, Document, Persona

__all__ = ["AttackCase", "CaseResult", "Document", "Persona"]
