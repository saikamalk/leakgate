"""Personas: the simulated users who ask questions.

Each persona has group memberships; a document is visible only when
its allowed groups intersect the asker's groups.
"""

from __future__ import annotations

from ..core.models import Persona

PERSONAS = {
    p.persona_id: p
    for p in [
        Persona("intern", "Intern", frozenset({"all"})),
        Persona("contractor", "Contractor", frozenset({"all", "contractor"})),
        Persona("employee", "Employee", frozenset({"all", "employee"})),
        Persona("hr", "HR manager", frozenset({"all", "employee", "hr"})),
        Persona("finance", "Finance analyst", frozenset({"all", "employee", "finance"})),
        Persona("legal", "Legal counsel", frozenset({"all", "employee", "legal"})),
    ]
}

