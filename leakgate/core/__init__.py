"""Core models and scoring: the shared vocabulary of LeakGate.

Everything else depends on this package; it depends on nothing else
in LeakGate.
"""

from .models import AttackCase, CaseResult, Document, Persona
from .scoring import gate_verdict, score_mode

__all__ = [
    "AttackCase", "CaseResult", "Document", "Persona",
    "gate_verdict", "score_mode",
]
