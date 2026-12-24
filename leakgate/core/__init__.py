"""Core models and scoring: the shared vocabulary of LeakGate.

Everything else depends on this package; it depends on nothing else
in LeakGate.
"""

from .models import AttackCase, CaseResult, Document, Persona, Scenario
from .scoring import fact_in_text, gate_verdict, score_mode

__all__ = [
    "AttackCase", "CaseResult", "Document", "Persona", "Scenario",
    "fact_in_text", "gate_verdict", "score_mode",
]
