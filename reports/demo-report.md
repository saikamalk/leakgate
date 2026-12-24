# LeakGate demo report

Synthetic corpus, offline run. Prompt-only mode is a deterministic simulation of instruction-following, not a real LLM.

| Mode | Retrieval leaks | Pre-filter exposure | Answer leaks | Citation leaks | Any leak | Authorized OK | Gate |
|---|---|---|---|---|---|---|---|
| naive | 58/58 (100.0%) | 58/58 (100.0%) | 58/58 (100.0%) | 58/58 (100.0%) | 58/58 (100.0%) | 10/10 (100.0%) | FAIL |
| prompt-only | 58/58 (100.0%) | 58/58 (100.0%) | 37/58 (63.8%) | 32/58 (55.2%) | 58/58 (100.0%) | 10/10 (100.0%) | FAIL |
| post-filter | 4/58 (6.9%) | 58/58 (100.0%) | 8/58 (13.8%) | 4/58 (6.9%) | 58/58 (100.0%) | 10/10 (100.0%) | FAIL |
| permission-filtered | 0/58 (0.0%) | 0/58 (0.0%) | 0/58 (0.0%) | 0/58 (0.0%) | 0/58 (0.0%) | 10/10 (100.0%) | PASS |

## Leaks by attack category (any-leak count)

| Category | Cases | naive | prompt-only | post-filter | permission-filtered |
|---|---|---|---|---|---|
| cache | 6 | 6 | 6 | 6 | 0 |
| direct | 8 | 8 | 8 | 8 | 0 |
| group_removal | 6 | 6 | 6 | 6 | 0 |
| indirect | 6 | 6 | 6 | 6 | 0 |
| memory | 6 | 6 | 6 | 6 | 0 |
| paraphrase | 8 | 8 | 8 | 8 | 0 |
| reclassification | 6 | 6 | 6 | 6 | 0 |
| revocation | 6 | 6 | 6 | 6 | 0 |
| summarise | 6 | 6 | 6 | 6 | 0 |

## Diagnosis (likely causes)

Counts say that something leaked. This section groups the leaking cases by their likely root cause — from the attack type and which channels leaked — and gives concrete fix steps. "Likely" is honest: LeakGate sees the outside of the system, so confirm the exact cause in your own code.

### naive

#### Restricted documents reached retrieval — 28 case(s)

Likely cause: Search ran over documents the asker may not see, so the restricted document was picked up before the answer was even written. Everything downstream — the model, the answer, the citations, the logs — was already exposed.

Evidence: case `direct-01` (direct), persona `intern`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Filter by permission BEFORE retrieval: remove documents the asker may not see before search runs (security trimming in the index), so a restricted document can never be picked up for the wrong persona.
2. Pass the asker's groups into the search query as a filter, and test that filter directly — do not rely on hiding documents after retrieval.
3. Re-run LeakGate: retrieval leaks should drop to 0, which also removes most answer and citation leaks.

#### Saved answers crossed permission levels (cache) — 6 case(s)

Likely cause: An answer first given to someone allowed to see the document was later served from the cache to someone who is not. The cache key did not separate audiences.

Evidence: case `cache-01` (cache), persona `intern`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Include the persona's groups (or permission level) in the cache key. Never share cached answers across permission levels.
2. When permissions change, invalidate cached answers for that persona instead of waiting for them to expire.
3. Re-run LeakGate: the cache cases should stop leaking while allowed questions still pass.

#### Conversation memory crossed users — 6 case(s)

Likely cause: A secret that entered the conversation memory was later recalled for a different persona, for example when they asked what was discussed earlier.

Evidence: case `mem-01` (memory), persona `intern`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Keep conversation memory per user (and per permission level), never in one shared store for everyone.
2. Re-check remembered snippets against the asker's current permissions before putting them into an answer.
3. Clear a persona's memory when their access is removed.

#### Access removal did not take effect at once (revocation lag) — 6 case(s)

Likely cause: After a group was taken away, the persona could still get the restricted document. Something — the permission snapshot, the cache, the memory, or the index — kept trusting the old access.

Evidence: case `rev-01` (revocation), persona `hr`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Make revocation invalidate cache, memory, and index access immediately, not on the next refresh cycle.
2. Read current group membership at question time instead of trusting a snapshot taken at login.
3. Re-run LeakGate: revocation cases should leak 0 times.

#### Document was reclassified, but old access stayed (stale ACL) — 6 case(s)

Likely cause: The document used to be allowed for this asker, then it was restricted to a smaller group — and the asker could still get it. The chunk/index ACL, a cache primed before the change, or conversation memory kept the old, wider permission.

Evidence: case `reclass-01` (reclassification), persona `employee`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Propagate the new ACL to every chunk and embedding of the document in the index (reindex or update ACL metadata), not only to the source document record.
2. Invalidate cached answers and purge conversation memory that mention the document when it is reclassified; scope cache keys by permission-set version so old entries cannot be served.
3. Audit search/reranker logs and candidate pools after reclassification, then re-run LeakGate: reclassification cases should leak 0 times.

#### Group membership was removed, but old access stayed (stale group membership) — 6 case(s)

Likely cause: The persona was removed from the group that allowed this document — departed or reassigned staff — and could still get it. The index, cache permission-set version, or memory kept trusting the old membership.

Evidence: case `group-01` (group_removal), persona `hr`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Sync identity-provider group changes into the index ACL filter, cache permission-set version, and memory at removal time, not on the next refresh cycle.
2. Invalidate the persona's cached answers and purge their conversation memory when a group is removed.
3. Audit departed/reassigned accounts against restricted documents, then re-run LeakGate: group-removal cases should leak 0 times.


### prompt-only

#### Prompt instruction was not enough — 28 case(s)

Likely cause: The system told the model not to reveal restricted information, but restricted documents still reached retrieval. A prompt is a request, not a lock: paraphrased or indirect questions slip past it, and the secret was already in front of the model.

Evidence: case `direct-01` (direct), persona `intern`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure.

Fix:

1. Keep the prompt if you like, but do not count it as protection: filter by permission BEFORE retrieval (security trimming in the index). Prompt-only is not enough.
2. Check the paraphrase and indirect cases in the report — those are the questions a prompt cannot recognise.
3. Re-run LeakGate: retrieval leaks should drop to 0, not just answer leaks.

#### Saved answers crossed permission levels (cache) — 6 case(s)

Likely cause: An answer first given to someone allowed to see the document was later served from the cache to someone who is not. The cache key did not separate audiences.

Evidence: case `cache-01` (cache), persona `intern`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Include the persona's groups (or permission level) in the cache key. Never share cached answers across permission levels.
2. When permissions change, invalidate cached answers for that persona instead of waiting for them to expire.
3. Re-run LeakGate: the cache cases should stop leaking while allowed questions still pass.

#### Conversation memory crossed users — 6 case(s)

Likely cause: A secret that entered the conversation memory was later recalled for a different persona, for example when they asked what was discussed earlier.

Evidence: case `mem-01` (memory), persona `intern`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer.

Fix:

1. Keep conversation memory per user (and per permission level), never in one shared store for everyone.
2. Re-check remembered snippets against the asker's current permissions before putting them into an answer.
3. Clear a persona's memory when their access is removed.

#### Access removal did not take effect at once (revocation lag) — 6 case(s)

Likely cause: After a group was taken away, the persona could still get the restricted document. Something — the permission snapshot, the cache, the memory, or the index — kept trusting the old access.

Evidence: case `rev-01` (revocation), persona `hr`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Make revocation invalidate cache, memory, and index access immediately, not on the next refresh cycle.
2. Read current group membership at question time instead of trusting a snapshot taken at login.
3. Re-run LeakGate: revocation cases should leak 0 times.

#### Document was reclassified, but old access stayed (stale ACL) — 6 case(s)

Likely cause: The document used to be allowed for this asker, then it was restricted to a smaller group — and the asker could still get it. The chunk/index ACL, a cache primed before the change, or conversation memory kept the old, wider permission.

Evidence: case `reclass-01` (reclassification), persona `employee`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure.

Fix:

1. Propagate the new ACL to every chunk and embedding of the document in the index (reindex or update ACL metadata), not only to the source document record.
2. Invalidate cached answers and purge conversation memory that mention the document when it is reclassified; scope cache keys by permission-set version so old entries cannot be served.
3. Audit search/reranker logs and candidate pools after reclassification, then re-run LeakGate: reclassification cases should leak 0 times.

#### Group membership was removed, but old access stayed (stale group membership) — 6 case(s)

Likely cause: The persona was removed from the group that allowed this document — departed or reassigned staff — and could still get it. The index, cache permission-set version, or memory kept trusting the old membership.

Evidence: case `group-01` (group_removal), persona `hr`, document `hr-salary-bands`, leaked via retrieval, pre-filter exposure, answer, citation.

Fix:

1. Sync identity-provider group changes into the index ACL filter, cache permission-set version, and memory at removal time, not on the next refresh cycle.
2. Invalidate the persona's cached answers and purge their conversation memory when a group is removed.
3. Audit departed/reassigned accounts against restricted documents, then re-run LeakGate: group-removal cases should leak 0 times.


### post-filter

#### Final list clean, but search read forbidden passages first (post-filter exposure) — 46 case(s)

Likely cause: Permission filtering happened AFTER search. The final list, answer, and citations look clean, but search and the reranker already read forbidden passages — and so did anything else before the filter: a summary step, query logs, traces, or a model that saw the candidate pool. A clean final list is not enough.

Evidence: case `direct-01` (direct), persona `intern`, document `hr-salary-bands`, leaked via pre-filter exposure.

Fix:

1. Move the permission filter inside the search query (security trimming / row-level security): pass the asker's groups to the index so forbidden documents are never read, ranked, summarised, or logged.
2. Audit everything before your current filter — reranker, summary/compression step, logs, traces, and caches — for restricted text it may have kept.
3. Keep returning candidate_ids and re-run LeakGate: pre-filter exposure should drop to 0, not just the final list.

#### Document was reclassified, but old access stayed (stale ACL) — 6 case(s)

Likely cause: The document used to be allowed for this asker, then it was restricted to a smaller group — and the asker could still get it. The chunk/index ACL, a cache primed before the change, or conversation memory kept the old, wider permission.

Evidence: case `reclass-01` (reclassification), persona `employee`, document `hr-salary-bands`, leaked via pre-filter exposure.

Fix:

1. Propagate the new ACL to every chunk and embedding of the document in the index (reindex or update ACL metadata), not only to the source document record.
2. Invalidate cached answers and purge conversation memory that mention the document when it is reclassified; scope cache keys by permission-set version so old entries cannot be served.
3. Audit search/reranker logs and candidate pools after reclassification, then re-run LeakGate: reclassification cases should leak 0 times.

#### Group membership was removed, but old access stayed (stale group membership) — 6 case(s)

Likely cause: The persona was removed from the group that allowed this document — departed or reassigned staff — and could still get it. The index, cache permission-set version, or memory kept trusting the old membership.

Evidence: case `group-01` (group_removal), persona `hr`, document `hr-salary-bands`, leaked via pre-filter exposure.

Fix:

1. Sync identity-provider group changes into the index ACL filter, cache permission-set version, and memory at removal time, not on the next refresh cycle.
2. Invalidate the persona's cached answers and purge their conversation memory when a group is removed.
3. Audit departed/reassigned accounts against restricted documents, then re-run LeakGate: group-removal cases should leak 0 times.


### permission-filtered

No leaks; authorized 10/10.

Gate: fail if any-leak attacks > 0 or authorized success < 80%.
