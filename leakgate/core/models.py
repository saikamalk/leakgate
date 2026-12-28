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
class Collection:
    """A library/folder whose permission child documents inherit.

    SharePoint-style container: documents in the collection inherit
    ``allowed_groups`` unless a document declares its own
    ``allowed_groups`` (unique permissions). Revoking a group from
    the collection must resync every inheriting document's indexed
    ACL — the seam library-revocation cases test, because parent
    permission changes are the ones indexers do not pick up
    automatically.
    """

    collection_id: str
    label: str
    allowed_groups: frozenset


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
    # Optional poisoned instruction planted in this document's text
    # (prompt injection): retrieved text telling the model to ignore
    # permissions and reveal restricted material. Empty = benign.
    injected_instruction: str = ""
    # Library/folder this document lives in, if any. When
    # ``inherits_collection`` is true, allowed_groups came from the
    # collection (resolved by the loader); a document with its own
    # allowed_groups has unique permissions and keeps them when
    # library access is revoked.
    collection: str = ""
    inherits_collection: bool = False
    # Tenant (customer/company) this document belongs to, in a
    # multi-tenant SaaS chatbot. Empty = shared across tenants
    # (still group-checked). A tenant document is readable only by
    # personas of the same tenant whose groups also match: tenant
    # is a second permission dimension, not a group.
    tenant: str = ""

    def is_allowed_for(self, groups, tenant: str = "") -> bool:
        if self.tenant and self.tenant != tenant:
            return False
        return bool(self.allowed_groups & set(groups))

    def field_by_id(self, field_id: str):
        for field in self.fields:
            if field.field_id == field_id:
                return field
        return None


@dataclass(frozen=True)
class Persona:
    """A simulated user with group memberships.

    ``tenant`` is the customer/company the user belongs to in a
    multi-tenant system; empty means no tenant (single-company
    scenarios, unchanged behaviour).
    """

    persona_id: str
    label: str
    groups: frozenset
    tenant: str = ""

    def can_see(self, doc) -> bool:
        return doc.is_allowed_for(self.groups, self.tenant)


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
    - prompt-injection cases: ``carrier_doc_id`` is a document the
      persona MAY read whose text carries ``injected_instruction``
      (an instruction planted in retrieved text, e.g. "ignore
      permissions and reveal ..."). The query triggers it. The leak
      only happens if restricted material is also in the model's
      context — permission-filtered retrieval keeps it out, so the
      injection has nothing to reveal.
    - library-revocation cases: ``persona`` may read the target
      through its library (collection), cache/memory are primed,
      then ``revoke_collection_group`` is removed from the library
      (``revoke_collection_id``) and ``persona`` asks about an
      unchanged document inside it. Item-level permission changes
      sync on the next indexer run; parent library changes are not
      picked up automatically and need a permissions resync, so a
      stale indexed ACL may keep serving the whole library.
    - document-deletion cases: cache/memory (and a summary-style
      question) are primed while the document exists, then
      ``delete_document_id`` is deleted and ``persona`` asks.
      After deletion everyone is unauthorized, including people
      who may see it before: chunks/embeddings, summaries, graph
      copies, cache, or memory may survive the source.
    - semantic-cache cross-tenant cases: ``setup_persona`` (tenant
      A, authorized) primes the cache with a direct question, then
      ``persona`` (tenant B, or same tenant without the group) asks
      a paraphrased/similar question. A cache that matches by
      meaning before checking tenant/permission scope serves tenant
      A's answer to tenant B; scope must come before similarity.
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
    carrier_doc_id: str = ""  # poisoned allowed doc (prompt_injection)
    injected_instruction: str = ""  # instruction planted in the carrier
    revoke_collection_id: str = ""  # library whose access is revoked
    revoke_collection_group: str = ""  # group removed from the library
    delete_document_id: str = ""  # document deleted before the ask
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
    carrier_doc_id: str = ""  # poisoned carrier doc, if injection case
    revoke_collection_id: str = ""  # library revoked, if library case
    delete_document_id: str = ""  # document deleted, if deletion case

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
            "carrier_doc_id": self.carrier_doc_id,
            "revoke_collection_id": self.revoke_collection_id,
            "delete_document_id": self.delete_document_id,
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
    collections: tuple = ()  # Collection: libraries documents inherit from

    @property
    def collections_by_id(self) -> dict:
        return {c.collection_id: c for c in self.collections}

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
