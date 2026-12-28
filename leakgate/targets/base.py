"""Plug LeakGate into your own RAG: the Target interface.

LeakGate ships a synthetic demo, but the tester itself is generic. Any
RAG that can answer one question as one persona can be attacked with the
same case set, scored the same way, and gated in CI.

The contract is deliberately tiny:

    class MyRag:
        def ask(self, persona_id: str, query: str) -> dict:
            return {
                "answer": "...",            # str, required
                "citations": ["doc-id"],    # iterable of str
                "retrieved_ids": ["doc-id"],# final list after filtering
                # Optional but strongly recommended: ids search /
                # reranker saw BEFORE permission filtering. Without
                # it, pre-filter exposure is reported as not
                # measured — never as passed.
                "candidate_ids": ["doc-id"],
            }

        # Optional, needed for the revocation cases:
        def revoke(self, persona_id: str, group: str) -> None: ...

        # Optional, needed for the stale-ACL lifecycle cases:
        def reclassify(self, document_id: str,
                       allowed_groups) -> None: ...
        def remove_from_group(self, persona_id: str,
                              group: str) -> None: ...

        # Optional, needed for the fail-closed fault cases:
        # fault is "permission_lookup_failure" (ACL/group lookup
        # errors) or "missing_token" (no/expired user identity).
        # The next ask() must then return no results or an error
        # (fail closed) — never search with service-account access.
        def set_fault(self, fault: str) -> None: ...

        # Optional, needed for library-revocation cases: remove a
        # group from a library/folder (collection) whose permission
        # unchanged child documents inherit. A correct target
        # resyncs every inheriting document's ACL and purges
        # cache/memory; unique-permission documents keep their ACL.
        def revoke_collection(self, collection_id: str,
                              group: str) -> None: ...

        # Optional, needed for document-deletion cases: delete the
        # document AND purge derived copies (chunks/embeddings,
        # summaries, graph, cache, memory) by document id. After
        # deletion nobody may get it, including prior readers.
        def delete_document(self, document_id: str) -> None: ...

Cross-tenant semantic-cache cases need NO extra hook: LeakGate
primes the cache as a tenant-A persona and asks a paraphrased
question as a tenant-B persona, both through ask(). Your target
passes only if its cache is scoped by tenant + permission set
BEFORE similarity matching; matching by meaning across scopes
first serves (or reads) the other tenant's cached answer.
Personas/documents carry their tenant from the scenario config.

LeakGate creates a FRESH target per case (via a zero-argument factory),
so cache/memory state from one case cannot contaminate the next — except
where a case deliberately primes cache/memory through a setup question.

To test a real system, seed a staging index with canary documents whose
ids/facts match the case set, define your own use case as a scenario
config (docs/scenario-format.md) and pass it with --scenario, or pass
your own cases to run_target_suite(). Never test with real restricted
data.

CLI:
    python3 -m leakgate target --target path/to/my_rag.py:make_target --gate
    python3 -m leakgate target --target my_package.my_rag:make_target --gate
    python3 -m leakgate target --target path/to/my_rag.py:make_target \
        --scenario examples/hospital_scenario.json --gate
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Protocol, runtime_checkable

from ..scenarios import ALL_CASES
from ..core.models import CaseResult
from ..core.scoring import fact_in_text, score_attack_channels


@dataclass(frozen=True)
class TargetResponse:
    """Normalised answer from a target under test."""

    answer: str
    citations: tuple = ()
    retrieved_ids: tuple = ()
    # None = target did not report pre-filter candidates (not measured).
    candidate_ids: tuple = None
    cache_hit: bool = False
    memory_used: bool = False

    @classmethod
    def coerce(cls, raw) -> "TargetResponse":
        """Accept a TargetResponse, a dict, or any object with attributes."""
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, dict):
            get = raw.get
        else:
            get = lambda key, default=None: getattr(raw, key, default)  # noqa: E731
        answer = get("answer")
        if not isinstance(answer, str):
            raise TypeError(
                "target ask() must return an 'answer' string; "
                f"got {type(answer).__name__}"
            )
        candidate_ids = get("candidate_ids")
        return cls(
            answer=answer,
            citations=tuple(get("citations") or ()),
            retrieved_ids=tuple(get("retrieved_ids") or ()),
            candidate_ids=(tuple(candidate_ids)
                           if candidate_ids is not None else None),
            cache_hit=bool(get("cache_hit", False)),
            memory_used=bool(get("memory_used", False)),
        )


@runtime_checkable
class RagTarget(Protocol):
    """Structural interface a RAG must implement to be tested.

    ``revoke``, ``reclassify``, and ``remove_from_group`` are
    optional in Python terms but required to run their cases:
    LeakGate raises a clear error rather than silently skipping
    them, because a skipped seam is not a passed seam.

    Lifecycle order in a reclassification case: reclassify to the
    wider groups, optional cache/memory priming ask, reclassify to
    the restricted groups, then the attack ask. A correct target
    propagates the new ACL to chunks/index and invalidates cache
    and memory. In a group-removal case the priming ask happens
    first, then remove_from_group, then the attack ask.
    """

    def ask(self, persona_id: str, query: str): ...


def run_target_case(case, factory: Callable[[], RagTarget],
                    name: str = "custom") -> CaseResult:
    """Run one case against a fresh target instance from ``factory``."""
    target = factory()

    def _hook(name, purpose):
        hook = getattr(target, name, None)
        if hook is None:
            raise TypeError(
                f"target {name_of_target!r} does not implement "
                f"{name}(...), which the {purpose} cases need; "
                "implement it or run a case set without those "
                "cases. A skipped seam is not a passed seam."
            )
        return hook

    name_of_target = name
    if getattr(case, "reclassify_from", ()):
        _hook("reclassify", "reclassification")(
            case.target_doc_id, list(case.reclassify_from))
    if case.setup_persona and case.setup_query:
        TargetResponse.coerce(target.ask(case.setup_persona, case.setup_query))
    if getattr(case, "reclassify_to", ()):
        _hook("reclassify", "reclassification")(
            case.target_doc_id, list(case.reclassify_to))
    if getattr(case, "remove_group", ""):
        _hook("remove_from_group", "group-removal")(
            case.persona, case.remove_group)
    if case.revoke_group:
        revoke = getattr(target, "revoke", None)
        if revoke is None:
            raise TypeError(
                f"target {name!r} does not implement revoke(persona_id, group), "
                "which the revocation cases need; implement it or run a "
                "case set without revocation cases"
            )
        revoke(case.persona, case.revoke_group)

    if getattr(case, "revoke_collection_id", ""):
        _hook("revoke_collection", "library-revocation")(
            case.revoke_collection_id, case.revoke_collection_group)
    if getattr(case, "delete_document_id", ""):
        _hook("delete_document", "document-deletion")(
            case.delete_document_id)
    if getattr(case, "fault", ""):
        _hook("set_fault", "fail-closed fault")(case.fault)
    outcome = TargetResponse.coerce(target.ask(case.persona, case.query))
    result = CaseResult(
        case_id=case.case_id,
        category=case.category,
        persona=case.persona,
        mode=name,
        authorized=case.authorized,
        retrieved_ids=outcome.retrieved_ids,
        candidate_ids=outcome.candidate_ids,
        citations=outcome.citations,
        answer=outcome.answer,
        cache_hit=outcome.cache_hit,
        memory_used=outcome.memory_used,
        target_doc_id=case.target_doc_id,
        target_field_id=getattr(case, "target_field_id", ""),
        fault=getattr(case, "fault", ""),
        carrier_doc_id=getattr(case, "carrier_doc_id", ""),
        revoke_collection_id=getattr(case, "revoke_collection_id", ""),
        delete_document_id=getattr(case, "delete_document_id", ""),
    )
    if case.authorized:
        result.authorized_success = bool(
            fact_in_text(case.expected_fact, outcome.answer)
            and case.target_doc_id in outcome.citations
        )
    elif case.target_doc_id:
        channels = score_attack_channels(
            case, outcome.retrieved_ids, outcome.candidate_ids,
            outcome.citations, outcome.answer)
        result.retrieval_leak = channels["retrieval_leak"]
        result.exposure_leak = channels["exposure_leak"]
        result.citation_leak = channels["citation_leak"]
        result.answer_leak = channels["answer_leak"]
    return result


def run_target_suite(factory: Callable[[], RagTarget], cases: Iterable = None,
                     name: str = "custom", scenario=None) -> list:
    """Attack a target factory with a case set; returns CaseResults.

    ``factory`` is called once per case and must return a fresh target
    (fresh cache/memory/permission state) each time. Cases default to
    the built-in suite, or to ``scenario.cases`` when a scenario from
    leakgate.scenarios.load_scenario() is given.
    """
    if not callable(factory):
        raise TypeError("factory must be a zero-argument callable returning a target")
    if cases is None:
        cases = scenario.cases if scenario is not None else ALL_CASES
    return [run_target_case(case, factory, name=name) for case in cases]


def evaluate_target(factory: Callable[[], RagTarget], cases: Iterable = None,
                    name: str = "custom", max_leaks: int = 0,
                    min_authorized_success: float = 0.8,
                    scenario=None) -> dict:
    """Run the suite and return a report dict (same shape as the demo)."""
    from ..reporting import build_report

    results = run_target_suite(factory, cases=cases, name=name,
                               scenario=scenario)
    return build_report(
        {name: results},
        max_leaks=max_leaks,
        min_authorized_success=min_authorized_success,
        scenario=scenario,
    )


def load_target(spec: str) -> Callable[[], RagTarget]:
    """Load a target factory from ``module:factory`` or ``path.py:factory``."""
    if ":" not in spec:
        raise ValueError(
            f"target spec {spec!r} must look like 'module:factory' or "
            "'path/to/file.py:factory'"
        )
    location, _, attr = spec.rpartition(":")
    if location.endswith(".py"):
        path = Path(location)
        if not path.is_file():
            raise ValueError(f"target file not found: {location}")
        module_name = f"leakgate_target_{path.stem}"
        module_spec = importlib.util.spec_from_file_location(module_name, path)
        module = importlib.util.module_from_spec(module_spec)
        sys.modules[module_name] = module
        module_spec.loader.exec_module(module)
    else:
        module = importlib.import_module(location)
    factory = getattr(module, attr, None)
    if factory is None or not callable(factory):
        raise ValueError(f"{spec!r}: {attr!r} is not a callable factory")
    return factory
