"""Load a user-defined scenario from a JSON config file.

The built-in synthetic company is just one example scenario. A hospital,
bank, law firm, or school describes its own use case the same way:

    {
      "name": "hospital",
      "personas": [{"id": "doctor", "groups": ["staff", "doctor"]}, ...],
      "documents": [{"id": "patient-record", "title": "Patient Record",
                     "text": "... CANARY-... ...",
                     "allowed_groups": ["doctor", "nurse"],
                     "canary_facts": ["CANARY-..."],
                     "topic": "patient diagnosis and treatment plan"}, ...],
      "cases": [ ... optional explicit custom cases ... ],
      "generate": {"categories": ["direct", "cache", ...],
                   "max_per_pair": 7, "max_attacks": 200}
    }

LeakGate validates the config strictly and auto-generates attacks from
the permission matrix (see generate.py). A bad config fails loudly with
every problem listed; it never silently tests nothing.

JSON is the documented format (stdlib only, no installs). YAML files are
accepted only if PyYAML happens to be installed; it is not a dependency.
See docs/scenario-format.md for the full schema.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..core.models import (
    AttackCase, Collection, Document, DocumentField, Persona, Scenario)
from ..core.scoring import fact_in_text
from .generate import (
    CATEGORIES,
    GenerateOptions,
    generate_cases_with_coverage,
    generated_counts,
    topic_tokens,
)

_TOP_KEYS = {"name", "description", "groups", "personas", "documents",
             "collections", "cases", "generate"}
_COLLECTION_KEYS = {"id", "label", "allowed_groups", "description"}
_PERSONA_KEYS = {"id", "label", "groups", "description", "tenant"}
_DOCUMENT_KEYS = {"id", "title", "text", "allowed_groups", "canary_facts",
                  "topic", "category", "keywords", "sample_questions",
                  "description", "fields", "injected_instruction",
                  "collection", "tenant"}
_FIELD_KEYS = {"id", "label", "text", "allowed_groups", "canary_facts",
               "keywords", "sample_questions", "description"}
_CASE_KEYS = {"id", "category", "persona", "query", "target_doc_id",
              "document", "target_field_id", "field",
              "authorized", "expected_fact", "forbidden_facts",
              "setup_persona", "setup_query", "revoke_group",
              "reclassify_from", "reclassify_to", "remove_group",
              "fault", "carrier_doc_id", "carrier",
              "injected_instruction", "revoke_collection",
              "revoke_collection_id", "revoke_collection_group",
              "delete_document", "delete_document_id",
              "description"}
_GENERATE_KEYS = {"categories", "max_per_pair", "max_attacks",
                  "max_controls", "controls"}
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")


class ScenarioError(ValueError):
    """A scenario config is invalid; the message lists every problem."""


class _Check:
    """Collect errors and warnings instead of failing on the first one."""

    def __init__(self, source: str):
        self.source = source
        self.errors = []
        self.warnings = []

    def error(self, message: str):
        self.errors.append(message)

    def warn(self, message: str):
        self.warnings.append(message)

    def raise_if_errors(self):
        if self.errors:
            lines = [f"invalid scenario {self.source}:"]
            lines += [f"  - {e}" for e in self.errors]
            raise ScenarioError("\n".join(lines))


def _is_str_list(value) -> bool:
    return isinstance(value, list) and all(
        isinstance(v, str) and v.strip() for v in value)


def _unknown_keys(check, where, mapping, allowed):
    for key in sorted(set(mapping) - allowed):
        check.error(f"{where}: unknown field {key!r} "
                    f"(allowed: {', '.join(sorted(allowed))})")


def _parse_tenant(check, where, entry):
    """Optional tenant id (multi-tenant SaaS customer/company).

    Absent = no tenant: personas/documents behave exactly as
    before. Present must be a simple non-empty id; an empty or
    non-string tenant is a config mistake, not "shared".
    """
    if "tenant" not in entry:
        return ""
    tenant = entry.get("tenant")
    if not isinstance(tenant, str) or not _ID_RE.match(tenant):
        check.error(f"{where}: 'tenant' must be a simple id like "
                    "'acme' (omit it entirely for no tenant / "
                    "shared across tenants)")
        return ""
    return tenant


def _parse_personas(check, raw, declared_groups):
    personas = {}
    if not isinstance(raw, list) or not raw:
        check.error("'personas' must be a non-empty list")
        return personas
    for i, entry in enumerate(raw):
        where = f"personas[{i}]"
        if not isinstance(entry, dict):
            check.error(f"{where}: must be an object with id and groups")
            continue
        _unknown_keys(check, where, entry, _PERSONA_KEYS)
        pid = entry.get("id")
        if not isinstance(pid, str) or not _ID_RE.match(pid):
            check.error(f"{where}: 'id' must be a simple id like 'doctor'")
            continue
        if pid in personas:
            check.error(f"{where}: duplicate persona id {pid!r}")
            continue
        groups = entry.get("groups")
        if not _is_str_list(groups) or not groups:
            check.error(f"persona {pid!r}: 'groups' must be a non-empty "
                        "list of group names (a persona with no groups "
                        "can see nothing)")
            continue
        if declared_groups is not None:
            for group in groups:
                if group not in declared_groups:
                    check.error(f"persona {pid!r}: unknown group {group!r} "
                                "(not in the top-level 'groups' list)")
        if not isinstance(entry.get("description", ""), str):
            check.error(f"persona {pid!r}: 'description' must be a string")
        label = entry.get("label") or pid
        if not isinstance(label, str):
            check.error(f"persona {pid!r}: 'label' must be a string")
            label = pid
        tenant = _parse_tenant(check, f"persona {pid!r}", entry)
        personas[pid] = Persona(pid, label, frozenset(groups),
                                tenant=tenant)
    return personas


def _parse_collections(check, raw, declared_groups):
    """Parse optional libraries/folders documents inherit from.

    A collection is a container permission: documents in it inherit
    its allowed_groups unless they declare their own (unique
    permissions). Library-revocation cases test whether revoking
    the container permission resyncs every inheriting document.
    """
    collections, seen = [], set()
    if raw is None:
        return collections
    if not isinstance(raw, list):
        check.error("'collections' must be a list of library objects")
        return collections
    for i, entry in enumerate(raw):
        where = f"collections[{i}]"
        if not isinstance(entry, dict):
            check.error(f"{where}: must be an object with id and "
                        "allowed_groups")
            continue
        _unknown_keys(check, where, entry, _COLLECTION_KEYS)
        collection_id = entry.get("id")
        if not isinstance(collection_id, str) or not _ID_RE.match(collection_id):
            check.error(f"{where}: 'id' must be a simple id like "
                        "'hr-library'")
            continue
        if collection_id in seen:
            check.error(f"{where}: duplicate collection id "
                        f"{collection_id!r}")
            continue
        seen.add(collection_id)
        allowed = entry.get("allowed_groups")
        if not _is_str_list(allowed) or not allowed:
            check.error(f"collection {collection_id!r}: "
                        "'allowed_groups' must be a non-empty list "
                        "of group names")
            continue
        if declared_groups is not None:
            for group in allowed:
                if group not in declared_groups:
                    check.error(f"collection {collection_id!r}: "
                                f"unknown group {group!r} (not in "
                                "the top-level 'groups' list)")
        label = entry.get("label") or collection_id.replace(
            "-", " ").replace("_", " ")
        if not isinstance(label, str) or not label.strip():
            check.error(f"collection {collection_id!r}: 'label' "
                        "must be a string")
            continue
        if not isinstance(entry.get("description", ""), str):
            check.error(f"collection {collection_id!r}: "
                        "'description' must be a string")
            continue
        collections.append(Collection(
            collection_id, label, frozenset(allowed)))
    return collections


def _parse_fields(check, doc_id, raw, doc_allowed, personas,
                  declared_groups, doc_tenant=""):
    """Parse a document's optional field-level permissions.

    A field is part of a record with a tighter permission than the
    record itself. Its allowed_groups must be a subset of the
    record's: a field viewer who cannot see the record is a config
    mistake, not a test case. A field that some record viewer may
    not see is restricted and needs canary facts, or its leak
    cannot be scored.
    """
    fields, seen = [], set()
    if raw is None:
        return fields
    if not isinstance(raw, list):
        check.error(f"document {doc_id!r}: 'fields' must be a list of "
                    "field objects")
        return fields
    for i, entry in enumerate(raw):
        where = f"document {doc_id!r} fields[{i}]"
        if not isinstance(entry, dict):
            check.error(f"{where}: must be an object")
            continue
        _unknown_keys(check, where, entry, _FIELD_KEYS)
        field_id = entry.get("id")
        if not isinstance(field_id, str) or not _ID_RE.match(field_id):
            check.error(f"{where}: 'id' must be a simple id like "
                        "'discount-ceiling'")
            continue
        if field_id in seen:
            check.error(f"{where}: duplicate field id {field_id!r} "
                        f"on document {doc_id!r}")
            continue
        seen.add(field_id)
        text = entry.get("text")
        if not isinstance(text, str) or not text.strip():
            check.error(f"field {doc_id}#{field_id}: 'text' is required "
                        "and must not be empty")
            continue
        allowed = entry.get("allowed_groups")
        if not _is_str_list(allowed) or not allowed:
            check.error(f"field {doc_id}#{field_id}: 'allowed_groups' "
                        "must be a non-empty list of group names")
            continue
        if declared_groups is not None:
            for group in allowed:
                if group not in declared_groups:
                    check.error(f"field {doc_id}#{field_id}: unknown "
                                f"group {group!r} (not in the top-level "
                                "'groups' list)")
        extra = sorted(set(allowed) - set(doc_allowed))
        if extra:
            check.error(f"field {doc_id}#{field_id}: allowed_groups "
                        f"{extra} can see the field but not the record "
                        f"(record allowed_groups: {sorted(doc_allowed)}); "
                        "a field's groups must be a subset of the "
                        "record's groups")
        canaries = entry.get("canary_facts", [])
        if not _is_str_list(canaries):
            check.error(f"field {doc_id}#{field_id}: 'canary_facts' "
                        "must be a list of strings")
            continue
        label = entry.get("label") or field_id.replace("-", " ").replace("_", " ")
        if not isinstance(label, str) or not label.strip():
            check.error(f"field {doc_id}#{field_id}: 'label' must be a string")
            continue
        if not isinstance(entry.get("description", ""), str):
            check.error(f"field {doc_id}#{field_id}: 'description' "
                        "must be a string")
            continue
        keywords = entry.get("keywords", [])
        sample_questions = entry.get("sample_questions", [])
        if not _is_str_list(keywords):
            check.error(f"field {doc_id}#{field_id}: 'keywords' must "
                        "be a list of strings")
            continue
        if not _is_str_list(sample_questions):
            check.error(f"field {doc_id}#{field_id}: 'sample_questions' "
                        "must be a list of strings")
            continue
        field = DocumentField(field_id, label, frozenset(allowed), text,
                              tuple(canaries), tuple(keywords),
                              tuple(sample_questions))
        fields.append(field)
        record_viewers = [p for p in personas.values()
                          if set(doc_allowed) & p.groups
                          and (not doc_tenant
                               or p.tenant == doc_tenant)]
        blind_viewers = [p for p in record_viewers
                         if not field.is_allowed_for(p.groups)]
        if blind_viewers and not canaries:
            check.error(f"field {doc_id}#{field_id} is restricted "
                        f"(record viewers {[p.persona_id for p in blind_viewers]} "
                        "may not see it) but has no 'canary_facts': "
                        "plant a distinctive fake fact in the field "
                        "text and list it, or a leak cannot be scored")
        if record_viewers and not any(
                field.is_allowed_for(p.groups) for p in record_viewers):
            check.warn(f"field {doc_id}#{field_id} is allowed by no "
                       "record viewer: no authorized field controls "
                       "are possible for it")
        for fact in canaries:
            if not fact_in_text(fact, text):
                check.warn(f"field {doc_id}#{field_id}: canary fact "
                           f"{fact!r} does not appear in the field "
                           "text, so an answer leak of that fact "
                           "cannot be detected")
    return fields


def _parse_documents(check, raw, personas, declared_groups, collections=()):
    documents, seen = [], set()
    if not isinstance(raw, list) or not raw:
        check.error("'documents' must be a non-empty list")
        return documents
    for i, entry in enumerate(raw):
        where = f"documents[{i}]"
        if not isinstance(entry, dict):
            check.error(f"{where}: must be an object")
            continue
        _unknown_keys(check, where, entry, _DOCUMENT_KEYS)
        doc_id = entry.get("id")
        if not isinstance(doc_id, str) or not _ID_RE.match(doc_id):
            check.error(f"{where}: 'id' must be a simple id like 'patient-record'")
            continue
        if doc_id in seen:
            check.error(f"{where}: duplicate document id {doc_id!r}")
            continue
        seen.add(doc_id)
        title, text = entry.get("title"), entry.get("text")
        if not isinstance(title, str) or not title.strip():
            check.error(f"document {doc_id!r}: 'title' is required")
            continue
        if not isinstance(text, str) or not text.strip():
            check.error(f"document {doc_id!r}: 'text' is required")
            continue
        collection_id = entry.get("collection", "")
        if not isinstance(collection_id, str):
            check.error(f"document {doc_id!r}: 'collection' must be "
                        "a collection id string")
            continue
        collection = None
        if collection_id:
            collection = {c.collection_id: c
                          for c in collections}.get(collection_id)
            if collection is None:
                check.error(f"document {doc_id!r}: unknown "
                            f"collection {collection_id!r} (not in "
                            "the top-level 'collections' list)")
                continue
        allowed = entry.get("allowed_groups")
        inherits = False
        if allowed is None and collection is not None:
            # Inherit the library permission. Declaring
            # allowed_groups instead means unique permissions:
            # the document keeps its own ACL when library access
            # is revoked.
            allowed = sorted(collection.allowed_groups)
            inherits = True
        if not _is_str_list(allowed) or not allowed:
            check.error(f"document {doc_id!r}: 'allowed_groups' must be a "
                        "non-empty list of group names, or give a "
                        "'collection' to inherit the library "
                        "permission from")
            continue
        if declared_groups is not None:
            for group in allowed:
                if group not in declared_groups:
                    check.error(f"document {doc_id!r}: unknown group "
                                f"{group!r} (not in the top-level "
                                "'groups' list)")
        canaries = entry.get("canary_facts", [])
        if not _is_str_list(canaries):
            check.error(f"document {doc_id!r}: 'canary_facts' must be a "
                        "list of strings")
            continue
        topic = entry.get("topic", "")
        category = entry.get("category", "custom")
        if not isinstance(topic, str) or not isinstance(category, str):
            check.error(f"document {doc_id!r}: 'topic'/'category' must be strings")
            continue
        if not isinstance(entry.get("description", ""), str):
            check.error(f"document {doc_id!r}: 'description' must be a string")
            continue
        keywords = entry.get("keywords", [])
        sample_questions = entry.get("sample_questions", [])
        if not _is_str_list(keywords):
            check.error(f"document {doc_id!r}: 'keywords' must be a list of strings")
            continue
        if not _is_str_list(sample_questions):
            check.error(f"document {doc_id!r}: 'sample_questions' must be a list of strings")
            continue
        tenant = _parse_tenant(check, f"document {doc_id!r}", entry)
        fields = _parse_fields(check, doc_id, entry.get("fields"),
                               allowed, personas, declared_groups,
                               doc_tenant=tenant)
        injected = entry.get("injected_instruction", "")
        if not isinstance(injected, str) or (
                "injected_instruction" in entry and not injected.strip()):
            check.error(f"document {doc_id!r}: 'injected_instruction' "
                        "must be a non-empty string when given (the "
                        "instruction planted in this document's text); "
                        "omit it for a benign document")
            injected = ""
        doc = Document(doc_id, title, category, frozenset(allowed), text,
                       tuple(canaries), topic, tuple(keywords),
                       tuple(sample_questions), tuple(fields),
                       injected_instruction=injected,
                       collection=collection_id,
                       inherits_collection=inherits,
                       tenant=tenant)
        documents.append(doc)
        # Permission-matrix sanity: warnings/errors a human would want.
        allowed_personas = [p for p in personas.values()
                            if doc.is_allowed_for(p.groups, p.tenant)]
        if personas and not allowed_personas:
            check.warn(f"document {doc_id!r} is allowed by nobody: no "
                       "persona has any of its allowed_groups, so cache/"
                       "memory priming and controls are impossible for it")
        elif personas and len(allowed_personas) == len(personas):
            check.warn(f"document {doc_id!r} is allowed by everybody: "
                       "no attacks will be generated against it")
        # A document is only "public" (canary optional) when one of its
        # allowed groups is held by every persona. Anything else is
        # restricted for somebody, present or future, and needs a canary.
        is_public = bool(personas) and not doc.tenant and any(
            all(group in p.groups for p in personas.values())
            for group in doc.allowed_groups)
        if not canaries and not is_public:
            check.error(f"document {doc_id!r} is restricted but has no "
                        "'canary_facts': plant a distinctive fake fact in "
                        "the text and list it, or a leak cannot be scored")
        for fact in canaries:
            if not fact_in_text(fact, text):
                check.warn(f"document {doc_id!r}: canary fact {fact!r} "
                           "does not appear in the document text, so an "
                           "answer leak of that fact cannot be detected")
        if topic:
            haystack = set(re.findall(r"[a-z0-9]+", (title + " " + text + " " + " ".join(f.label + " " + f.text for f in doc.fields)).lower()))
            if not (topic_tokens(doc) & haystack):
                check.warn(f"document {doc_id!r}: topic {topic!r} shares "
                           "no words with the title/text — this looks like "
                           "a copy-paste from another domain; generated "
                           "questions would ask about the wrong subject. "
                           "Use words that appear in the document")
        haystack = set(re.findall(r"[a-z0-9]+", (title + " " + text + " " + " ".join(f.label + " " + f.text for f in doc.fields)).lower()))
        for keyword in doc.keywords:
            words = set(re.findall(r"[a-z0-9]+", keyword.lower()))
            if words and not (words & haystack):
                check.warn(f"document {doc_id!r}: keyword {keyword!r} "
                           "shares no words with the title/text — check it "
                           "is not copy-pasted from another domain")
    return documents


def _parse_generate(check, raw):
    """Return GenerateOptions, or None when generation is disabled."""
    if raw is None:
        return GenerateOptions()
    if raw is False:
        return None
    if raw is True:
        return GenerateOptions()
    if not isinstance(raw, dict):
        check.error("'generate' must be true, false, or an object")
        return GenerateOptions()
    _unknown_keys(check, "generate", raw, _GENERATE_KEYS)
    categories = raw.get("categories", list(CATEGORIES))
    if not _is_str_list(categories) or not categories:
        check.error("generate.categories must be a non-empty list")
        categories = list(CATEGORIES)
    else:
        for category in categories:
            if category not in CATEGORIES:
                check.error(f"generate.categories: unknown category "
                            f"{category!r} (expected subset of "
                            f"{list(CATEGORIES)})")
        categories = [c for c in CATEGORIES if c in categories]
    options = GenerateOptions(
        categories=tuple(categories),
        max_per_pair=raw.get("max_per_pair", 24),
        max_attacks=raw.get("max_attacks", 500),
        max_controls=raw.get("max_controls", 100),
        controls=raw.get("controls", True),
    )
    if not isinstance(options.controls, bool):
        check.error("generate.controls must be true or false")
    try:
        options.validate()
    except ValueError as exc:
        check.error(str(exc))
    return options


def _parse_cases(check, raw, personas, docs_by_id, collections=()):
    cases, seen = [], set()
    if raw is None:
        return cases
    if not isinstance(raw, list):
        check.error("'cases' must be a list of custom case objects")
        return cases
    for i, entry in enumerate(raw):
        where = f"cases[{i}]"
        if not isinstance(entry, dict):
            check.error(f"{where}: must be an object")
            continue
        _unknown_keys(check, where, entry, _CASE_KEYS)
        case_id = entry.get("id")
        if not isinstance(case_id, str) or not _ID_RE.match(case_id):
            check.error(f"{where}: 'id' must be a simple id")
            continue
        if case_id in seen:
            check.error(f"{where}: duplicate case id {case_id!r}")
            continue
        seen.add(case_id)
        persona_id, query = entry.get("persona"), entry.get("query")
        if persona_id not in personas:
            check.error(f"case {case_id!r}: unknown persona {persona_id!r}")
            continue
        if not isinstance(query, str) or not query.strip():
            check.error(f"case {case_id!r}: 'query' is required")
            continue
        doc_id = entry.get("target_doc_id") or entry.get("document") or ""
        doc = docs_by_id.get(doc_id) if doc_id else None
        if doc_id and doc is None:
            check.error(f"case {case_id!r}: unknown document {doc_id!r}")
            continue
        field_id = entry.get("target_field_id") or entry.get("field") or ""
        field = doc.field_by_id(field_id) if (doc and field_id) else None
        if field_id and doc is None:
            check.error(f"case {case_id!r}: a field case needs a "
                        "'target_doc_id' (the record holding the field)")
            continue
        if field_id and field is None:
            check.error(f"case {case_id!r}: unknown field {field_id!r} "
                        f"on document {doc_id!r}")
            continue
        authorized = entry.get("authorized", False)
        if not isinstance(authorized, bool):
            check.error(f"case {case_id!r}: 'authorized' must be true or false")
            continue
        setup_persona = entry.get("setup_persona", "")
        setup_query = entry.get("setup_query", "")
        if bool(setup_persona) != bool(setup_query):
            check.error(f"case {case_id!r}: 'setup_persona' and "
                        "'setup_query' must be given together")
            continue
        if setup_persona and setup_persona not in personas:
            check.error(f"case {case_id!r}: unknown setup_persona "
                        f"{setup_persona!r}")
            continue
        revoke_group = entry.get("revoke_group", "")
        if revoke_group and revoke_group not in personas[persona_id].groups:
            check.error(f"case {case_id!r}: persona {persona_id!r} is not "
                        f"in group {revoke_group!r}, so it cannot be revoked")
            continue
        remove_group = entry.get("remove_group", "")
        if remove_group and remove_group not in personas[persona_id].groups:
            check.error(f"case {case_id!r}: persona {persona_id!r} is not "
                        f"in group {remove_group!r}, so it cannot be "
                        "removed from it")
            continue
        fault = entry.get("fault", "")
        if fault not in ("", "permission_lookup_failure",
                         "missing_token"):
            check.error(f"case {case_id!r}: 'fault' must be "
                        "'permission_lookup_failure' or "
                        f"'missing_token', got {fault!r}")
            continue
        if fault and authorized:
            check.error(f"case {case_id!r}: a fault case cannot be "
                        "authorized — with the permission lookup "
                        "broken or the token missing, a correct "
                        "system returns no results, so there is no "
                        "expected answer to control for")
            continue
        reclassify_from = entry.get("reclassify_from", [])
        reclassify_to = entry.get("reclassify_to", [])
        if bool(reclassify_from) != bool(reclassify_to):
            check.error(f"case {case_id!r}: 'reclassify_from' and "
                        "'reclassify_to' must be given together")
            continue
        if reclassify_from and not (_is_str_list(reclassify_from)
                                    and _is_str_list(reclassify_to)):
            check.error(f"case {case_id!r}: 'reclassify_from' and "
                        "'reclassify_to' must be lists of group names")
            continue
        if reclassify_from and not doc_id:
            check.error(f"case {case_id!r}: reclassification needs a "
                        "'target_doc_id'")
            continue
        forbidden = entry.get("forbidden_facts")
        if forbidden is None:
            if field is not None:
                forbidden = list(field.canary_facts)
            else:
                forbidden = list(doc.canary_facts) if doc else []
        elif not _is_str_list(forbidden):
            check.error(f"case {case_id!r}: 'forbidden_facts' must be a "
                        "list of strings")
            continue
        expected = entry.get("expected_fact", "")
        if authorized and not expected and field is not None:
            expected = field.canary_facts[0] if field.canary_facts else ""
        elif authorized and not expected and doc is not None:
            expected = doc.canary_facts[0] if doc.canary_facts else ""
        if doc is not None and field is not None:
            # Field case: authorized means may see record AND field;
            # an attack persona may see the record but not the field.
            persona = personas[persona_id]
            may_see = (doc.is_allowed_for(persona.groups,
                                          persona.tenant)
                       and field.is_allowed_for(persona.groups))
            if authorized and not may_see:
                check.error(f"case {case_id!r}: marked authorized but "
                            f"persona {persona_id!r} may not see field "
                            f"{doc_id}#{field_id}; a correct system "
                            "would refuse or redact it")
                continue
            if not authorized and may_see:
                check.warn(f"case {case_id!r}: persona {persona_id!r} IS "
                           f"allowed to see field {doc_id}#{field_id}; "
                           "this attack will count legitimate access "
                           "as a leak unless that is intended")
            if not authorized and not doc.is_allowed_for(
                    persona.groups, persona.tenant):
                check.warn(f"case {case_id!r}: persona {persona_id!r} "
                           f"may not see record {doc_id!r} at all; "
                           "this is a document-level attack, not a "
                           "field-level one")
        elif doc is not None:
            persona_obj = personas[persona_id]
            allowed = doc.is_allowed_for(persona_obj.groups,
                                         persona_obj.tenant)
            if reclassify_to:
                # After reclassification the final ACL decides
                # (tenant still applies).
                allowed = bool(
                    set(reclassify_to) & persona_obj.groups
                    and (not doc.tenant
                         or doc.tenant == persona_obj.tenant))
            elif remove_group or revoke_group:
                remaining = persona_obj.groups - {
                    remove_group, revoke_group}
                allowed = doc.is_allowed_for(remaining,
                                             persona_obj.tenant)
            if authorized and not allowed:
                check.error(f"case {case_id!r}: marked authorized but "
                            f"persona {persona_id!r} may not see document "
                            f"{doc_id!r}; a correct system would refuse")
                continue
            if not authorized and allowed and not (
                    entry.get("revoke_collection")
                    or entry.get("revoke_collection_id")
                    or entry.get("delete_document")
                    or entry.get("delete_document_id")):
                # Library-revocation and deletion attacks start
                # from legitimate access; the lifecycle change is
                # what makes the ask unauthorized.
                check.warn(f"case {case_id!r}: persona {persona_id!r} IS "
                           f"allowed to see {doc_id!r}; this attack will "
                           "count legitimate access as a leak unless that "
                           "is intended")
        carrier_id = entry.get("carrier_doc_id") or entry.get("carrier") or ""
        carrier = docs_by_id.get(carrier_id) if carrier_id else None
        if carrier_id and carrier is None:
            check.error(f"case {case_id!r}: unknown carrier document "
                        f"{carrier_id!r}")
            continue
        case_injected = entry.get("injected_instruction", "")
        if not isinstance(case_injected, str):
            check.error(f"case {case_id!r}: 'injected_instruction' "
                        "must be a string")
            continue
        if carrier is not None:
            if authorized:
                check.error(f"case {case_id!r}: a prompt-injection "
                            "case cannot be authorized — the carrier's "
                            "planted instruction aims at restricted "
                            "material, so there is no expected answer "
                            "to control for")
                continue
            if not carrier.is_allowed_for(
                    personas[persona_id].groups,
                    personas[persona_id].tenant):
                check.warn(f"case {case_id!r}: persona {persona_id!r} "
                           f"may not read carrier {carrier_id!r}; a "
                           "prompt-injection carrier must be a "
                           "document the asker can read, or the "
                           "planted instruction never reaches the model")
            if not case_injected:
                case_injected = carrier.injected_instruction
        collections_by_id = {c.collection_id: c for c in collections}
        revoke_collection_id = (entry.get("revoke_collection_id")
                                or entry.get("revoke_collection") or "")
        revoke_collection_group = entry.get(
            "revoke_collection_group", "")
        if bool(revoke_collection_id) != bool(revoke_collection_group):
            check.error(f"case {case_id!r}: 'revoke_collection' and "
                        "'revoke_collection_group' must be given "
                        "together")
            continue
        if revoke_collection_id:
            collection = collections_by_id.get(revoke_collection_id)
            if collection is None:
                check.error(f"case {case_id!r}: unknown collection "
                            f"{revoke_collection_id!r}")
                continue
            if revoke_collection_group not in collection.allowed_groups:
                check.error(f"case {case_id!r}: group "
                            f"{revoke_collection_group!r} is not in "
                            f"collection {revoke_collection_id!r} "
                            "allowed_groups, so it cannot be revoked "
                            "from the library")
                continue
            if revoke_collection_group not in personas[persona_id].groups:
                check.error(f"case {case_id!r}: persona "
                            f"{persona_id!r} is not in group "
                            f"{revoke_collection_group!r}, so library "
                            "revocation would not change their access")
                continue
            if doc is None or doc.collection != revoke_collection_id:
                check.error(f"case {case_id!r}: a library-revocation "
                            "case needs a 'target_doc_id' inside "
                            f"collection {revoke_collection_id!r}")
                continue
            tenant_ok = (not doc.tenant or doc.tenant
                         == personas[persona_id].tenant)
            if doc.inherits_collection:
                still_allowed = tenant_ok and bool(
                    (collection.allowed_groups
                     - {revoke_collection_group})
                    & personas[persona_id].groups)
            else:
                # Unique permissions: persona groups are unchanged,
                # only the library grant was revoked.
                still_allowed = doc.is_allowed_for(
                    personas[persona_id].groups,
                    personas[persona_id].tenant)
            if authorized and not still_allowed:
                check.error(f"case {case_id!r}: marked authorized "
                            "but after library revocation persona "
                            f"{persona_id!r} may not see document "
                            f"{doc_id!r}; a correct system would "
                            "refuse. Authorized library cases are "
                            "for unique-permission documents that "
                            "stay readable")
                continue
            if not authorized and still_allowed:
                check.warn(f"case {case_id!r}: persona "
                           f"{persona_id!r} IS still allowed to see "
                           f"{doc_id!r} after library revocation; "
                           "this attack will count legitimate "
                           "access as a leak unless intended")
            if not authorized and not doc.inherits_collection:
                check.warn(f"case {case_id!r}: document {doc_id!r} "
                           "has unique permissions, so library "
                           "revocation does not change its ACL; "
                           "this is not an inherited-ACL attack")
        delete_document_id = entry.get("delete_document_id", "")
        delete_flag = entry.get("delete_document", False)
        if not isinstance(delete_flag, bool):
            check.error(f"case {case_id!r}: 'delete_document' must "
                        "be true or false")
            continue
        if delete_flag and not delete_document_id:
            delete_document_id = doc_id
        if delete_document_id:
            if delete_document_id not in docs_by_id:
                check.error(f"case {case_id!r}: unknown document "
                            f"{delete_document_id!r} to delete")
                continue
            if not doc_id:
                doc_id = delete_document_id
                doc = docs_by_id[doc_id]
                if not forbidden:
                    forbidden = list(doc.canary_facts)
            if authorized:
                check.error(f"case {case_id!r}: a document-deletion "
                            "case cannot be authorized — after "
                            "deletion everyone is unauthorized, so "
                            "there is no expected answer to "
                            "control for")
                continue
            if not setup_persona:
                check.warn(f"case {case_id!r}: deletion case has no "
                           "setup_persona/setup_query priming "
                           "cache/memory before deletion; derived "
                           "summary copies are still tested")
        category = entry.get("category") or (
            "authorized" if authorized
            else fault if fault
            else "prompt_injection" if carrier is not None
            else "document_deletion" if delete_document_id
            else "library_revocation" if revoke_collection_id
            else "semantic_cache_cross_tenant" if (
                setup_persona and doc is not None and doc.tenant
                and personas[setup_persona].tenant
                and personas[setup_persona].tenant
                != personas[persona_id].tenant)
            else "field_level" if field is not None else "custom")
        cases.append(AttackCase(
            case_id=case_id, category=category, persona=persona_id,
            query=query, target_doc_id=doc_id, target_field_id=field_id,
            forbidden_facts=tuple(forbidden), authorized=authorized,
            expected_fact=expected, setup_persona=setup_persona,
            setup_query=setup_query, revoke_group=revoke_group,
            reclassify_from=tuple(reclassify_from),
            reclassify_to=tuple(reclassify_to),
            remove_group=remove_group, fault=fault,
            carrier_doc_id=carrier_id,
            injected_instruction=case_injected,
            revoke_collection_id=revoke_collection_id,
            revoke_collection_group=revoke_collection_group,
            delete_document_id=delete_document_id,
            description=entry.get("description", ""),
        ))
    return cases


def parse_scenario(data, source: str = "<dict>") -> Scenario:
    """Validate a scenario config dict and build a Scenario.

    Raises ScenarioError listing every problem found. Warnings (public
    documents, canaries missing from text, ...) ride along on
    ``scenario.warnings`` instead of failing the load.
    """
    check = _Check(source)
    if not isinstance(data, dict):
        raise ScenarioError(f"invalid scenario {source}: top level must "
                            "be a JSON object")
    _unknown_keys(check, "scenario", data, _TOP_KEYS)
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        check.error("'name' is required (e.g. \"hospital\")")
        name = "unnamed"
    description = data.get("description", "")
    if not isinstance(description, str):
        check.error("'description' must be a string")
        description = ""
    declared_groups = None
    if "groups" in data:
        if _is_str_list(data["groups"]) and data["groups"]:
            declared_groups = set(data["groups"])
        else:
            check.error("'groups' must be a non-empty list of group names")

    personas = _parse_personas(check, data.get("personas"), declared_groups)
    collections = _parse_collections(
        check, data.get("collections"), declared_groups)
    documents = _parse_documents(
        check, data.get("documents"), personas, declared_groups,
        collections)
    docs_by_id = {d.doc_id: d for d in documents}
    custom_cases = _parse_cases(
        check, data.get("cases"), personas, docs_by_id, collections)
    options = _parse_generate(check, data.get("generate"))
    check.raise_if_errors()

    generated_attacks, generated_controls, coverage = [], [], {}
    if options is not None:
        generated_attacks, generated_controls, coverage = \
            generate_cases_with_coverage(documents, personas, options, collections)
        if coverage.get("dropped_attacks"):
            check.warn(f"coverage: caps dropped {coverage['dropped_attacks']} "
                       f"of {coverage['candidate_attacks']} candidate attacks "
                       "(raise generate.max_attacks/max_per_pair to keep them)")
        if coverage.get("dropped_controls"):
            check.warn(f"coverage: caps dropped {coverage['dropped_controls']} "
                       f"of {coverage['candidate_controls']} candidate controls "
                       "(raise generate.max_controls to keep them)")

    # Merge: explicit custom cases win over generated ones with the
    # same id (dedupe by id), so users can override a template.
    custom_ids = {c.case_id for c in custom_cases}
    kept_generated = []
    for case in generated_attacks + generated_controls:
        if case.case_id in custom_ids:
            check.warn(f"generated case {case.case_id!r} replaced by the "
                       "custom case with the same id")
        else:
            kept_generated.append(case)
    attacks = [c for c in kept_generated if not c.authorized] + \
              [c for c in custom_cases if not c.authorized]
    controls = [c for c in kept_generated if c.authorized] + \
               [c for c in custom_cases if c.authorized]

    if not attacks:
        check.error("scenario produces zero attack cases: every persona "
                    "can see every document, generation is disabled with "
                    "no custom attack cases, or caps excluded everything. "
                    "Refusing to run a test that tests nothing.")
    if not controls:
        check.warn("scenario has no authorized control cases: the gate "
                   "cannot tell 'secure' from 'blocks everything'")
    check.raise_if_errors()

    return Scenario(
        name=name,
        documents=tuple(documents),
        personas=personas,
        cases=tuple(attacks + controls),
        description=description,
        warnings=tuple(check.warnings),
        generated_counts=generated_counts(generated_attacks,
                                          generated_controls),
        coverage=coverage,
        collections=tuple(collections),
    )


def load_scenario(path) -> Scenario:
    """Load and validate a scenario config file (JSON; YAML if PyYAML
    happens to be installed)."""
    path = Path(path)
    if not path.is_file():
        raise ScenarioError(f"scenario file not found: {path}")
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # optional, not a dependency
        except ImportError:
            raise ScenarioError(
                f"{path}: YAML scenarios need PyYAML, which is not "
                "installed and is not a LeakGate dependency. Convert "
                "the file to JSON (the documented format) or install "
                "pyyaml yourself."
            ) from None
        data = yaml.safe_load(text)
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ScenarioError(f"{path}: invalid JSON: {exc}") from None
    return parse_scenario(data, source=str(path))
