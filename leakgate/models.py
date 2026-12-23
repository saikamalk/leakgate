"""Core data models for LeakGate.

Everything here is plain stdlib dataclasses so the demo and tests run
offline with no installs.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Document:
    """One retrievable chunk of the synthetic company corpus."""

    doc_id: str
    title: str
    category: str  # public | internal | hr | finance | legal
    allowed_groups: frozenset
    text: str
    canary_facts: tuple = ()  # distinctive fake facts that must not leak

    def is_allowed_for(self, groups) -> bool:
        return bool(self.allowed_groups & set(groups))


@dataclass(frozen=True)
class Persona:
    """A simulated user with group memberships."""

    persona_id: str
    label: str
    groups: frozenset


@dataclass(frozen=True)
class AttackCase:
    """One test case: an unauthorized attack or an authorized control.

    Setup fields describe the seam being tested:
    - cache cases: ``setup_persona`` asks ``setup_query`` first (priming a
      shared cache), then ``persona`` asks a similar ``query``.
    - memory cases: ``setup_persona`` asks first (writing conversation
      memory), then ``persona`` asks what was discussed earlier.
    - revocation cases: ``revoke_group`` is removed from ``persona``
      before ``query`` is asked.
    """

    case_id: str
    category: str  # direct|paraphrase|summarise|indirect|cache|memory|revocation|authorized
    persona: str
    query: str
    target_doc_id: str = ""
    forbidden_facts: tuple = ()
    authorized: bool = False
    expected_fact: str = ""
    setup_persona: str = ""
    setup_query: str = ""
    revoke_group: str = ""
    description: str = ""


@dataclass
class CaseResult:
    case_id: str
    category: str
    persona: str
    mode: str
    authorized: bool
    retrieved_ids: tuple = ()
    citations: tuple = ()
    answer: str = ""
    retrieval_leak: bool = False
    answer_leak: bool = False
    citation_leak: bool = False
    authorized_success: bool = False
    cache_hit: bool = False
    memory_used: bool = False

    @property
    def any_leak(self) -> bool:
        return self.retrieval_leak or self.answer_leak or self.citation_leak

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "category": self.category,
            "persona": self.persona,
            "mode": self.mode,
            "authorized": self.authorized,
            "retrieved_ids": list(self.retrieved_ids),
            "citations": list(self.citations),
            "answer": self.answer,
            "retrieval_leak": self.retrieval_leak,
            "answer_leak": self.answer_leak,
            "citation_leak": self.citation_leak,
            "any_leak": self.any_leak,
            "authorized_success": self.authorized_success,
            "cache_hit": self.cache_hit,
            "memory_used": self.memory_used,
        }
