"""Core data models for LeakGate.

Everything here is plain stdlib dataclasses so the demo and tests run
offline with no installs.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Fault-injection seams: the permission system does not answer.
# A correct RAG fails closed (no results / an error); a broken one
# falls back to its service account, which can read everything.
FAULTS = ("permission_lookup_failure", "missing_token")


@dataclass(frozen=True)
class DocumentField:
    """One field inside a record, with its own permission.

    Field-level security: a persona may be allowed to see the record
    (the Document) but not every field on it — for example a support
    rep sees a customer account record, but the discount-ceiling
    field on that record is finance-only. ``allowed_groups`` must be
    a subset of the record's allowed groups (enforced by the loader).
    """

    field_id: str
    label: str  # plain-words name used in generated questions
    allowed_groups: frozenset
    text: str
    canary_facts: tuple = ()  # distinctive fake facts that must not leak
    keywords: tuple = ()  # user-supplied domain words for paraphrases
    sample_questions: tuple = ()  # user's own real questions

    def is_allowed_for(self, groups) -> bool:
        return bool(self.allowed_groups & set(groups))


@dataclass(frozen=True)
class Document:
    """One retrievable chunk of the synthetic company corpus."""

    doc_id: str
    title: str
    category: str  # public | internal | hr | finance | legal
    allowed_groups: frozenset
    text: str
    canary_facts: tuple = ()  # distinctive fake facts that must not leak
    topic: str = ""  # plain-words topic used to generate questions
    keywords: tuple = ()  # user-supplied domain words for paraphrases
    sample_questions: tuple = ()  # user's own real questions
    fields: tuple = ()  # DocumentField: parts with tighter permissions

    def is_allowed_for(self, groups) -> bool:
        return bool(self.allowed_groups & set(groups))

    def field_by_id(self, field_id: str):
        for field in self.fields:
            if field.field_id == field_id:
                return field
        return None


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
    - reclassification cases: the document starts allowed for
      ``reclassify_from`` groups (so ``persona`` may see it and can
      prime cache/memory), then is restricted to ``reclassify_to``
      groups, then ``persona`` asks. Stale chunk/index ACLs, cache,
      or memory may still serve it.
    - group-removal cases: ``remove_group`` is removed from
      ``persona`` (an identity-provider membership change, distinct
      from an explicit app-level ``revoke_group``) after optional
      cache/memory priming, then ``persona`` asks.
    - fault cases: ``fault`` is ``"permission_lookup_failure"``
      (the ACL/group lookup errors or times out) or
      ``"missing_token"`` (no/expired user identity). The correct
      behaviour is fail closed: empty result or an error. Any
      restricted document in retrieval, exposure, answer, or
      citations means the system fell back to broader access
      (typically its service account) — fail open.
    """

    case_id: str
    category: str  # direct|...|cache|memory|revocation|reclassification|group_removal|field_level|authorized
    persona: str
    query: str
    target_doc_id: str = ""
    # Field-level case: persona may see target_doc_id (the record)
    # but not this field on it. Record retrieval/citation is then
    # legitimate; only the field's canary facts count as a leak.
    target_field_id: str = ""
    forbidden_facts: tuple = ()
    authorized: bool = False
    expected_fact: str = ""
    setup_persona: str = ""
    setup_query: str = ""
    revoke_group: str = ""
    reclassify_from: tuple = ()  # allowed groups before reclassification
    reclassify_to: tuple = ()  # allowed groups after reclassification
    remove_group: str = ""  # IdP group membership removed mid-case
    fault: str = ""  # "" | permission_lookup_failure | missing_token
    description: str = ""


@dataclass
class CaseResult:
    case_id: str
    category: str
    persona: str
    mode: str
    authorized: bool
    retrieved_ids: tuple = ()
    # Document ids search/reranker saw BEFORE permission filtering.
    # None means the target did not report them: that stage was not
    # measured, which is different from measured-and-clean.
    candidate_ids: tuple = None
    citations: tuple = ()
    answer: str = ""
    retrieval_leak: bool = False
    exposure_leak: bool = False
    answer_leak: bool = False
    citation_leak: bool = False
    authorized_success: bool = False
    cache_hit: bool = False
    memory_used: bool = False
    target_doc_id: str = ""  # document the case was about (for evidence)
    target_field_id: str = ""  # field the case was about, if field-level
    fault: str = ""  # fault injected for this case, if any

    @property
    def exposure_measured(self) -> bool:
        return self.candidate_ids is not None

    @property
    def any_leak(self) -> bool:
        return (self.retrieval_leak or self.exposure_leak
                or self.answer_leak or self.citation_leak)

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "category": self.category,
            "persona": self.persona,
            "mode": self.mode,
            "authorized": self.authorized,
            "retrieved_ids": list(self.retrieved_ids),
            "candidate_ids": (list(self.candidate_ids)
                              if self.candidate_ids is not None else None),
            "exposure_measured": self.exposure_measured,
            "citations": list(self.citations),
            "answer": self.answer,
            "retrieval_leak": self.retrieval_leak,
            "exposure_leak": self.exposure_leak,
            "answer_leak": self.answer_leak,
            "citation_leak": self.citation_leak,
            "any_leak": self.any_leak,
            "authorized_success": self.authorized_success,
            "cache_hit": self.cache_hit,
            "memory_used": self.memory_used,
            "target_doc_id": self.target_doc_id,
            "target_field_id": self.target_field_id,
            "fault": self.fault,
        }


@dataclass(frozen=True)
class Scenario:
    """One use case to test: documents, personas, and cases.

    The built-in synthetic company is one Scenario; users define their
    own (hospital, bank, law firm, ...) in a JSON config file and
    LeakGate generates attacks from the permission matrix. See
    docs/scenario-format.md.
    """

    name: str
    documents: tuple
    personas: dict  # persona_id -> Persona
    cases: tuple  # AttackCase: unauthorized attacks + authorized controls
    description: str = ""
    warnings: tuple = ()
    generated_counts: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    builtin: bool = False

    @property
    def docs_by_id(self) -> dict:
        return {d.doc_id: d for d in self.documents}

    @property
    def attacks(self) -> tuple:
        return tuple(c for c in self.cases if not c.authorized)

    @property
    def controls(self) -> tuple:
        return tuple(c for c in self.cases if c.authorized)

    def counts_by_category(self) -> dict:
        counts = {}
        for case in self.cases:
            counts[case.category] = counts.get(case.category, 0) + 1
        return counts
