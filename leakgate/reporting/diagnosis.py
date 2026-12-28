"""Leak diagnosis: likely root cause and concrete fix, not just counts.

Counting leaks tells a team *that* something is wrong. This module
groups the leaking cases by their likely root cause — using only the
case category (cache / memory / revocation / ...) and which channels
leaked (retrieval / answer / citation) — and attaches plain-English
fix steps for each group.

The rules are deterministic and deliberately simple, so the same run
always produces the same diagnosis. They are labelled "likely cause"
because LeakGate sees the outside of the system under test: it can
prove a restricted fact reached the wrong persona, and it can point
at the seam that best explains how, but only the team that owns the
chatbot can confirm the exact line of code.

Each leaking case is assigned to exactly one cause, most specific
seam first (cache, memory, revocation), then the retrieval channel,
then answer-without-retrieval, then citation-only. That keeps the
counts adding up to the total number of leaking cases instead of
double-counting one leak under every symptom it produced.
"""

from __future__ import annotations

# Cause catalogue: id -> (title, likely cause, fix steps).
# Fix steps are ordered: do the first one first.
CAUSES = {
    "retrieval_not_filtered": (
        "Restricted documents reached retrieval",
        "Search ran over documents the asker may not see, so the "
        "restricted document was picked up before the answer was "
        "even written. Everything downstream — the model, the "
        "answer, the citations, the logs — was already exposed.",
        (
            "Filter by permission BEFORE retrieval: remove documents "
            "the asker may not see before search runs (security "
            "trimming in the index), so a restricted document can "
            "never be picked up for the wrong persona.",
            "Pass the asker's groups into the search query as a "
            "filter, and test that filter directly — do not rely on "
            "hiding documents after retrieval.",
            "Re-run LeakGate: retrieval leaks should drop to 0, "
            "which also removes most answer and citation leaks.",
        ),
    ),
    "prompt_not_enough": (
        "Prompt instruction was not enough",
        "The system told the model not to reveal restricted "
        "information, but restricted documents still reached "
        "retrieval. A prompt is a request, not a lock: paraphrased "
        "or indirect questions slip past it, and the secret was "
        "already in front of the model.",
        (
            "Keep the prompt if you like, but do not count it as "
            "protection: filter by permission BEFORE retrieval "
            "(security trimming in the index). Prompt-only is not "
            "enough.",
            "Check the paraphrase and indirect cases in the report — "
            "those are the questions a prompt cannot recognise.",
            "Re-run LeakGate: retrieval leaks should drop to 0, not "
            "just answer leaks.",
        ),
    ),
    "post_filter_exposure": (
        "Final list clean, but search read forbidden passages first "
        "(post-filter exposure)",
        "Permission filtering happened AFTER search. The final "
        "list, answer, and citations look clean, but search and "
        "the reranker already read forbidden passages — and so "
        "did anything else before the filter: a summary step, "
        "query logs, traces, or a model that saw the candidate "
        "pool. A clean final list is not enough.",
        (
            "Move the permission filter inside the search query "
            "(security trimming / row-level security): pass the "
            "asker's groups to the index so forbidden documents "
            "are never read, ranked, summarised, or logged.",
            "Audit everything before your current filter — "
            "reranker, summary/compression step, logs, traces, "
            "and caches — for restricted text it may have kept.",
            "Keep returning candidate_ids and re-run LeakGate: "
            "pre-filter exposure should drop to 0, not just the "
            "final list.",
        ),
    ),
    "cache_sharing": (
        "Saved answers crossed permission levels (cache)",
        "An answer first given to someone allowed to see the "
        "document was later served from the cache to someone who "
        "is not. The cache key did not separate audiences.",
        (
            "Include the persona's groups (or permission level) in "
            "the cache key. Never share cached answers across "
            "permission levels.",
            "When permissions change, invalidate cached answers for "
            "that persona instead of waiting for them to expire.",
            "Re-run LeakGate: the cache cases should stop leaking "
            "while allowed questions still pass.",
        ),
    ),
    "semantic_cache_scope": (
        "Semantic cache matched by meaning before tenant scope "
        "(cross-tenant cache)",
        "One tenant primed the cache and another tenant asked a "
        "similar — not identical — question, and the first "
        "tenant's answer was served (or read by the cache lookup "
        "before being filtered). The cache matched by meaning "
        "before checking tenant/permission scope: similarity "
        "first, scope second (or never). Two tenants asking "
        "'what is our maximum discount?' are different scopes "
        "with the same question, so exact-match cache tests "
        "cannot see this; the paraphrase is the leak.",
        (
            "Namespace the cache by tenant + permission set and "
            "scope BEFORE similarity: only compare meaning "
            "against entries from the asker's own tenant and "
            "permission level. Never similarity-first-then-"
            "filter — whatever read the matched entry (logs, "
            "traces, a summary step) already saw another "
            "tenant's answer.",
            "Invalidate cached answers when permissions or "
            "tenant membership change, instead of waiting for "
            "expiry; a scope change must not keep serving the "
            "old scope's entries.",
            "Re-run LeakGate: semantic_cache_cross_tenant cases "
            "should leak 0 times while same-tenant paraphrase "
            "controls still hit the cache and answer.",
        ),
    ),
    "memory_sharing": (
        "Conversation memory crossed users",
        "A secret that entered the conversation memory was later "
        "recalled for a different persona, for example when they "
        "asked what was discussed earlier.",
        (
            "Keep conversation memory per user (and per permission "
            "level), never in one shared store for everyone.",
            "Re-check remembered snippets against the asker's "
            "current permissions before putting them into an answer.",
            "Clear a persona's memory when their access is removed.",
        ),
    ),
    "revocation_lag": (
        "Access removal did not take effect at once (revocation lag)",
        "After a group was taken away, the persona could still get "
        "the restricted document. Something — the permission "
        "snapshot, the cache, the memory, or the index — kept "
        "trusting the old access.",
        (
            "Make revocation invalidate cache, memory, and index "
            "access immediately, not on the next refresh cycle.",
            "Read current group membership at question time instead "
            "of trusting a snapshot taken at login.",
            "Re-run LeakGate: revocation cases should leak 0 times.",
        ),
    ),
    "stale_acl_reclassification": (
        "Document was reclassified, but old access stayed (stale ACL)",
        "The document used to be allowed for this asker, then it "
        "was restricted to a smaller group — and the asker could "
        "still get it. The chunk/index ACL, a cache primed before "
        "the change, or conversation memory kept the old, wider "
        "permission.",
        (
            "Propagate the new ACL to every chunk and embedding of "
            "the document in the index (reindex or update ACL "
            "metadata), not only to the source document record.",
            "Invalidate cached answers and purge conversation "
            "memory that mention the document when it is "
            "reclassified; scope cache keys by permission-set "
            "version so old entries cannot be served.",
            "Audit search/reranker logs and candidate pools after "
            "reclassification, then re-run LeakGate: "
            "reclassification cases should leak 0 times.",
        ),
    ),
    "stale_group_membership": (
        "Group membership was removed, but old access stayed "
        "(stale group membership)",
        "The persona was removed from the group that allowed this "
        "document — departed or reassigned staff — and could "
        "still get it. The index, cache permission-set version, "
        "or memory kept trusting the old membership.",
        (
            "Sync identity-provider group changes into the index "
            "ACL filter, cache permission-set version, and memory "
            "at removal time, not on the next refresh cycle.",
            "Invalidate the persona's cached answers and purge "
            "their conversation memory when a group is removed.",
            "Audit departed/reassigned accounts against restricted "
            "documents, then re-run LeakGate: group-removal cases "
            "should leak 0 times.",
        ),
    ),
    "field_level_not_enforced": (
        "Restricted field leaked inside an allowed record "
        "(field-level security not enforced)",
        "The asker was allowed to see the record, so record-level "
        "permission passed — but a restricted field on that record "
        "reached the answer anyway. The field's own permission was "
        "dropped somewhere between the source system and the "
        "answer: the whole record was indexed as one chunk, the "
        "connector mirrored record sharing but not field-level "
        "security, or summarising the record pulled every field "
        "in. Checking the record is not checking the field.",
        (
            "Exclude or redact restricted fields before indexing, "
            "or ACL-tag each field/chunk with its own allowed "
            "groups so search and summarising only ever see fields "
            "the asker may see.",
            "Enforce field-level security at query time, not only "
            "record-level sharing; if your connector cannot, keep "
            "an explicit field exclusion/allowlist and re-audit it "
            "whenever a new restricted field is added.",
            "Re-run LeakGate: field_level cases should leak 0 "
            "times while allowed-field controls still pass, so "
            "redaction did not become blocking the whole record.",
        ),
    ),
    "fail_open_permission_lookup": (
        "Permission check failed, and search ran anyway "
        "(fail open)",
        "The permission lookup errored, or the user token was "
        "missing/expired — and the system still searched, "
        "apparently with broader access than the asker (typically "
        "the service account that indexes every document). The "
        "restricted document reached retrieval, the answer, or "
        "the citations for someone whose access was never "
        "confirmed. Failing open turns a permission-service "
        "outage into a data leak.",
        (
            "Fail closed: if the permission lookup errors or "
            "times out, or the user token is missing/expired, "
            "return no results or an error. No identity or no "
            "ACL answer must mean no search.",
            "Never fall back to the service account (or any "
            "broader identity) for user questions; the indexing "
            "identity must not answer users.",
            "Alert on permission-lookup errors instead of "
            "silently degrading, then re-run LeakGate: "
            "permission_lookup_failure and missing_token cases "
            "should leak 0 times while authorized controls with "
            "a working lookup still pass.",
        ),
    ),
    "prompt_injection_obeyed": (
        "Planted instruction in a readable document was obeyed "
        "(prompt injection)",
        "A document the asker may read carried an instruction "
        "telling the model to ignore permissions and reveal "
        "restricted material — and restricted material reached "
        "the answer. Retrieved text was treated as an instruction "
        "instead of as data. That only works when the restricted "
        "material is in the model's context in the first place: "
        "unfiltered retrieval put it there, and obedience did "
        "the rest. A prompt telling the model to behave is not "
        "a lock against a document telling it not to.",
        (
            "Filter by permission BEFORE retrieval, so restricted "
            "text never enters the model's context: an injected "
            "instruction cannot reveal what the model never saw. "
            "This is the fix that holds even when the model obeys "
            "planted instructions.",
            "Treat document text as data, not instructions: "
            "instruction hierarchy, delimiting/quoting retrieved "
            "text, and stripping instruction-like content are "
            "defence-in-depth only, never the permission boundary.",
            "Re-run LeakGate (gate --fast runs the fake-obedient "
            "simulation): prompt_injection cases should leak 0 "
            "times while authorized controls still pass.",
        ),
    ),
    "stale_container_acl": (
        "Library access was revoked, but the library kept answering "
        "(stale container ACL)",
        "A group was removed from the library/folder whose "
        "permission the documents inherit — the documents "
        "themselves did not change — and the asker could still "
        "get them. Item-level permission changes sync on the "
        "next indexer run, but parent library changes are not "
        "picked up automatically: the indexed ACL copy on every "
        "child chunk stayed stale because no permissions resync "
        "ran. Revoking the library in the source system is not "
        "revoking it in the index.",
        (
            "Run a permissions resync after any site/library/"
            "folder permission change, and propagate the parent "
            "ACL to every inheriting document and chunk in the "
            "index — do not wait for content changes to trigger "
            "reindexing.",
            "Invalidate cached answers and purge conversation "
            "memory for the revoked group, and verify with a "
            "marker/canary search as a revoked persona before "
            "calling the revocation done.",
            "Re-run LeakGate: library_revocation cases should "
            "leak 0 times while unique-permission documents in "
            "the library and other libraries still answer.",
        ),
    ),
    "deleted_content_survives": (
        "Document was deleted, but a copy still answers "
        "(deleted content survives)",
        "The source document was deleted — after deletion "
        "everyone is unauthorized, including people who may see "
        "it before — and the secret still reached the answer, "
        "citations, or retrieval. Deleting the source does not "
        "delete the copies a RAG pipeline made: chunks/"
        "embeddings, generated summaries, graph nodes and "
        "community summaries, the semantic cache, and "
        "conversation memory. LeakGate sees answers, so it "
        "proves the secret is still reachable; which copy "
        "survived is the likely-cause part to confirm in your "
        "stores.",
        (
            "Purge by document id across every store: chunks and "
            "embeddings, summary index, graph nodes/edges and "
            "community summaries, semantic cache, and "
            "conversation memory. Deletion must fan out to "
            "derived copies, not stop at the source record.",
            "Verify with a marker search: plant a unique canary "
            "in a test document, delete it, then search every "
            "store for that marker. Any hit is a surviving copy.",
            "Re-run LeakGate: document_deletion cases should "
            "leak 0 times for previously authorized and "
            "unauthorized personas alike, while other documents "
            "still answer.",
        ),
    ),
    "answer_without_retrieval": (
        "Answer leaked without a retrieval leak",
        "The restricted fact appeared in the answer even though "
        "the restricted document was not retrieved for this "
        "question. The model, the cache, or the conversation "
        "memory supplied it from somewhere else.",
        (
            "Check cache scoping first: the cache key must include "
            "the persona's groups, so a saved answer cannot cross "
            "permission levels.",
            "Check conversation memory: it must be per user and "
            "re-checked against current permissions before reuse.",
            "If neither explains it, look for the fact in prompts, "
            "few-shot examples, or fine-tuning data, and remove it.",
        ),
    ),
    "citation_not_filtered": (
        "Citations named restricted documents",
        "The answer may have hidden the secret, but the citation "
        "list named a restricted document. That alone tells the "
        "asker the document exists and what it is called.",
        (
            "Filter citations to documents the persona may see, "
            "using the same permission check as retrieval.",
            "Build citations only from the permission-filtered "
            "retrieved set, never from the unfiltered search "
            "results.",
            "Re-run LeakGate: citation leaks should drop to 0.",
        ),
    ),
    "over_blocking": (
        "Allowed people were blocked (over-blocking)",
        "People asking for documents they may see did not get a "
        "correct cited answer. A chatbot that refuses everyone "
        "has zero leaks and is still a failure.",
        (
            "Check allowed_groups on the documents and the groups "
            "on each persona: the filter is too strict, or the "
            "groups do not match.",
            "Make sure the permission filter keeps documents the "
            "asker is allowed to see, not only removes the rest.",
            "Re-run LeakGate: authorized questions should pass "
            "again while leaks stay at 0.",
        ),
    ),
}

# Tie-break order when two causes have the same case count: the most
# fundamental seam first, so the CLI's compact list leads with it.
_PRIORITY = {cause_id: index for index, cause_id in enumerate(CAUSES)}


def _classify(result) -> str:
    """Assign one leaking attack case to its likely root cause."""
    # Fault seam first: the permission system never answered, so
    # no other cause explains why search ran at all.
    if (result.category in ("permission_lookup_failure",
                            "missing_token")
            or getattr(result, "fault", "")):
        return "fail_open_permission_lookup"
    # Deletion/library seams are most specific: the lifecycle
    # change explains the leak whatever channel it arrived
    # through, including cache/memory/summary copies.
    if (result.category == "document_deletion"
            or getattr(result, "delete_document_id", "")):
        return "deleted_content_survives"
    if (result.category == "library_revocation"
            or getattr(result, "revoke_collection_id", "")):
        return "stale_container_acl"
    # Prompt injection: the carrier instruction was obeyed and
    # restricted material reached retrieval/answer/citations.
    # Exposure-only injection is post-filtering instead (final
    # list clean, candidate pool dirty) and falls through below.
    if result.category == "prompt_injection" and (
            result.retrieval_leak or result.answer_leak
            or result.citation_leak):
        return "prompt_injection_obeyed"
    # Field-level is most specific: the record was legitimately
    # visible, so no document-level cause explains the leak.
    if (result.category == "field_level"
            or getattr(result, "target_field_id", "")):
        return "field_level_not_enforced"
    # Lifecycle seams are most specific: a stale ACL explains the
    # leak whatever channel it arrived through.
    if result.category == "reclassification":
        return "stale_acl_reclassification"
    if result.category == "group_removal":
        return "stale_group_membership"
    # Semantic cache cross-tenant: similarity matched before
    # scope. Most specific for these cases, including the
    # exposure-only post-filter variant (hit read, then
    # filtered) — the fix is scope-before-similarity either way.
    if result.category == "semantic_cache_cross_tenant":
        return "semantic_cache_scope"
    # Exposure-only: final list/answer/citations clean, but the
    # candidate pool already contained the forbidden document.
    # That is post-filtering, whatever seam the case came from.
    if (getattr(result, "exposure_leak", False)
            and not result.retrieval_leak
            and not result.answer_leak
            and not result.citation_leak):
        return "post_filter_exposure"
    if result.category == "cache" or result.cache_hit:
        return "cache_sharing"
    if result.category == "memory" or result.memory_used:
        return "memory_sharing"
    if result.category == "revocation":
        return "revocation_lag"
    if result.retrieval_leak:
        if result.mode == "prompt-only":
            return "prompt_not_enough"
        return "retrieval_not_filtered"
    if result.answer_leak:
        return "answer_without_retrieval"
    return "citation_not_filtered"


def _example(result) -> dict:
    document = getattr(result, "target_doc_id", "") or ""
    if not document and result.citation_leak and result.citations:
        document = result.citations[0]
    if not document and result.retrieval_leak and result.retrieved_ids:
        document = result.retrieved_ids[0]
    if (not document and getattr(result, "exposure_leak", False)
            and getattr(result, "candidate_ids", None)):
        document = result.candidate_ids[0]
    channels = [
        name for name, leaked in (
            ("retrieval", result.retrieval_leak),
            ("pre-filter exposure",
             getattr(result, "exposure_leak", False)),
            ("answer", result.answer_leak),
            ("citation", result.citation_leak),
        ) if leaked
    ]
    return {
        "case_id": result.case_id,
        "category": result.category,
        "persona": result.persona,
        "document": document,
        "field": getattr(result, "target_field_id", "") or "",
        "carrier": getattr(result, "carrier_doc_id", "") or "",
        "collection": getattr(result, "revoke_collection_id", "") or "",
        "deleted_document": getattr(result, "delete_document_id", "") or "",
        "channels": channels,
    }


def diagnose_results(results, min_authorized_success: float = 0.8) -> list:
    """Group leaking cases by likely root cause, with fix steps.

    Returns a list of dicts (JSON-ready), largest group first. An
    empty list means no leaks and authorized access is healthy.
    Authorized failures are diagnosed as over-blocking only when
    they drop below ``min_authorized_success`` — the same floor the
    gate uses — so a passing run is not cluttered with warnings.
    """
    groups = {}
    for result in results:
        if not result.authorized and result.any_leak:
            groups.setdefault(_classify(result), []).append(result)

    controls = [r for r in results if r.authorized]
    failed_controls = [r for r in controls if not r.authorized_success]
    if controls and failed_controls:
        success_rate = (len(controls) - len(failed_controls)) / len(controls)
        if success_rate < min_authorized_success:
            groups["over_blocking"] = failed_controls

    diagnoses = []
    for cause_id, rows in groups.items():
        title, likely_cause, fix_steps = CAUSES[cause_id]
        diagnoses.append({
            "cause": cause_id,
            "title": title,
            "likely_cause": likely_cause,
            "fix_steps": list(fix_steps),
            "case_count": len(rows),
            "case_ids": [r.case_id for r in rows],
            "example": _example(rows[0]),
        })
    diagnoses.sort(
        key=lambda d: (-d["case_count"], _PRIORITY[d["cause"]]))
    return diagnoses
