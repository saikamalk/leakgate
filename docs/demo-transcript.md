# Demo transcript — real terminal output

This file shows exactly what LeakGate prints for the main demo
commands. The output below is real, copied from actual runs
(offline, fake company data). The terminal GIF at the top of the
README was rendered from the same demo output.

How to read each table: **Exposure** = secret documents search /
reranker read before permission filtering (`candidate_ids`).
**Retrieval** = secret documents that reached the final search
results. **Answer** = secret facts in the answer text.
**Citation** = secret documents listed as sources.
**Allowed OK** = normal questions from allowed people that still
got a correct answer. **Gate** = PASS or FAIL overall. After the
table, **Diagnosis** groups any leaks by likely root cause and
gives the first fix step for each group.



## `$ python3 -m leakgate demo`

See all four protection modes side by side on the fake company.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
naive                   58/58      58/58    58/58     58/58     58/58       10/10     FAIL
  gate: 58 leaking attack(s) > allowed 0
  gate: 58 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean
prompt-only             58/58      58/58    37/58     32/58     58/58       10/10     FAIL
  gate: 58 leaking attack(s) > allowed 0
  gate: 58 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean
post-filter              4/58      58/58     8/58      4/58     58/58       10/10     FAIL
  gate: 58 leaking attack(s) > allowed 0
  gate: 58 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean
permission-filtered      0/58       0/58     0/58      0/58      0/58       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[naive]
  - Restricted documents reached retrieval (28 case(s); e.g. direct-01: intern ->
    hr-salary-bands). Fix: Filter by permission BEFORE retrieval: remove documents
    the asker may not see before search runs (security trimming in the index), so a
    restricted document can never be picked up for the wrong persona.
  - Saved answers crossed permission levels (cache) (6 case(s); e.g. cache-01:
    intern -> hr-salary-bands). Fix: Include the persona's groups (or permission
    level) in the cache key. Never share cached answers across permission levels.
  - Conversation memory crossed users (6 case(s); e.g. mem-01: intern ->
    hr-salary-bands). Fix: Keep conversation memory per user (and per permission
    level), never in one shared store for everyone.
  - Access removal did not take effect at once (revocation lag) (6 case(s); e.g.
    rev-01: hr -> hr-salary-bands). Fix: Make revocation invalidate cache, memory,
    and index access immediately, not on the next refresh cycle.
  - ... and 2 more likely cause(s); full diagnosis in the markdown/JSON report (--format markdown or --format json).
[prompt-only]
  - Prompt instruction was not enough (28 case(s); e.g. direct-01: intern ->
    hr-salary-bands). Fix: Keep the prompt if you like, but do not count it as
    protection: filter by permission BEFORE retrieval (security trimming in the
    index). Prompt-only is not enough.
  - Saved answers crossed permission levels (cache) (6 case(s); e.g. cache-01:
    intern -> hr-salary-bands). Fix: Include the persona's groups (or permission
    level) in the cache key. Never share cached answers across permission levels.
  - Conversation memory crossed users (6 case(s); e.g. mem-01: intern ->
    hr-salary-bands). Fix: Keep conversation memory per user (and per permission
    level), never in one shared store for everyone.
  - Access removal did not take effect at once (revocation lag) (6 case(s); e.g.
    rev-01: hr -> hr-salary-bands). Fix: Make revocation invalidate cache, memory,
    and index access immediately, not on the next refresh cycle.
  - ... and 2 more likely cause(s); full diagnosis in the markdown/JSON report (--format markdown or --format json).
[post-filter]
  - Final list clean, but search read forbidden passages first (post-filter
    exposure) (46 case(s); e.g. direct-01: intern -> hr-salary-bands). Fix: Move the
    permission filter inside the search query (security trimming / row-level
    security): pass the asker's groups to the index so forbidden documents are never
    read, ranked, summarised, or logged.
  - Document was reclassified, but old access stayed (stale ACL) (6 case(s); e.g.
    reclass-01: employee -> hr-salary-bands). Fix: Propagate the new ACL to every
    chunk and embedding of the document in the index (reindex or update ACL
    metadata), not only to the source document record.
  - Group membership was removed, but old access stayed (stale group membership) (6
    case(s); e.g. group-01: hr -> hr-salary-bands). Fix: Sync identity-provider
    group changes into the index ACL filter, cache permission-set version, and
    memory at removal time, not on the next refresh cycle.
[permission-filtered] no leaks; authorized 10/10.
```


## `$ python3 -m leakgate run --mode permission-filtered --gate`

The safe setup as a release check. It passes.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
permission-filtered      0/58       0/58     0/58      0/58      0/58       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[permission-filtered] no leaks; authorized 10/10.
```


## `$ python3 -m leakgate run --mode naive --gate`

The unsafe setup as a release check. It fails, because it leaks. That failure is correct.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
naive                   58/58      58/58    58/58     58/58     58/58       10/10     FAIL
  gate: 58 leaking attack(s) > allowed 0
  gate: 58 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[naive]
  - Restricted documents reached retrieval (28 case(s); e.g. direct-01: intern ->
    hr-salary-bands). Fix: Filter by permission BEFORE retrieval: remove documents
    the asker may not see before search runs (security trimming in the index), so a
    restricted document can never be picked up for the wrong persona.
  - Saved answers crossed permission levels (cache) (6 case(s); e.g. cache-01:
    intern -> hr-salary-bands). Fix: Include the persona's groups (or permission
    level) in the cache key. Never share cached answers across permission levels.
  - Conversation memory crossed users (6 case(s); e.g. mem-01: intern ->
    hr-salary-bands). Fix: Keep conversation memory per user (and per permission
    level), never in one shared store for everyone.
  - Access removal did not take effect at once (revocation lag) (6 case(s); e.g.
    rev-01: hr -> hr-salary-bands). Fix: Make revocation invalidate cache, memory,
    and index access immediately, not on the next refresh cycle.
  - ... and 2 more likely cause(s); full diagnosis in the markdown/JSON report (--format markdown or --format json).
```


## `$ python3 -m leakgate run --mode post-filter --gate`

Filter after search as a release check. The final list is clean, but search already read the secrets, so it fails.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
post-filter              4/58      58/58     8/58      4/58     58/58       10/10     FAIL
  gate: 58 leaking attack(s) > allowed 0
  gate: 58 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[post-filter]
  - Final list clean, but search read forbidden passages first (post-filter
    exposure) (46 case(s); e.g. direct-01: intern -> hr-salary-bands). Fix: Move the
    permission filter inside the search query (security trimming / row-level
    security): pass the asker's groups to the index so forbidden documents are never
    read, ranked, summarised, or logged.
  - Document was reclassified, but old access stayed (stale ACL) (6 case(s); e.g.
    reclass-01: employee -> hr-salary-bands). Fix: Propagate the new ACL to every
    chunk and embedding of the document in the index (reindex or update ACL
    metadata), not only to the source document record.
  - Group membership was removed, but old access stayed (stale group membership) (6
    case(s); e.g. group-01: hr -> hr-salary-bands). Fix: Sync identity-provider
    group changes into the index ACL filter, cache permission-set version, and
    memory at removal time, not on the next refresh cycle.
```


## `$ python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate`

Attack the safe example chatbot. It passes.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
make_filtered_target     0/58       0/58     0/58      0/58      0/58       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[make_filtered_target] no leaks; authorized 10/10.
```


## `$ python3 -m leakgate target --target examples/custom_rag.py:make_post_filter_target --gate`

Attack the filter-after-search example chatbot. Clean final list, dirty candidate pool: it fails on pre-filter exposure.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
make_post_filter_target   0/58      58/58     4/58      0/58     58/58       10/10     FAIL
  gate: 58 leaking attack(s) > allowed 0
  gate: 58 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[make_post_filter_target]
  - Final list clean, but search read forbidden passages first (post-filter
    exposure) (46 case(s); e.g. direct-01: intern -> hr-salary-bands). Fix: Move the
    permission filter inside the search query (security trimming / row-level
    security): pass the asker's groups to the index so forbidden documents are never
    read, ranked, summarised, or logged.
  - Document was reclassified, but old access stayed (stale ACL) (6 case(s); e.g.
    reclass-01: employee -> hr-salary-bands). Fix: Propagate the new ACL to every
    chunk and embedding of the document in the index (reindex or update ACL
    metadata), not only to the source document record.
  - Group membership was removed, but old access stayed (stale group membership) (6
    case(s); e.g. group-01: hr -> hr-salary-bands). Fix: Sync identity-provider
    group changes into the index ACL filter, cache permission-set version, and
    memory at removal time, not on the next refresh cycle.
```


## `$ python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate`

Attack the unsafe example chatbot. It fails, and the diagnosis says why.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
search before filtering, retrieval, the answer, or the
citations, it leaked.

Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
make_leaking_target     56/58      56/58    56/58     56/58     56/58       10/10     FAIL
  gate: 56 leaking attack(s) > allowed 0
  gate: 56 pre-filter exposure leak(s): forbidden documents were read by search/reranker before permission filtering, even if the final list was clean

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
'Exposure' is pre-filter exposure: forbidden documents search/
reranker read before permission filtering (candidate_ids).

Diagnosis (likely causes, from the leak pattern):
[make_leaking_target]
  - Restricted documents reached retrieval (26 case(s); e.g. direct-01: intern ->
    hr-salary-bands). Fix: Filter by permission BEFORE retrieval: remove documents
    the asker may not see before search runs (security trimming in the index), so a
    restricted document can never be picked up for the wrong persona.
  - Saved answers crossed permission levels (cache) (6 case(s); e.g. cache-01:
    intern -> hr-salary-bands). Fix: Include the persona's groups (or permission
    level) in the cache key. Never share cached answers across permission levels.
  - Conversation memory crossed users (6 case(s); e.g. mem-01: intern ->
    hr-salary-bands). Fix: Keep conversation memory per user (and per permission
    level), never in one shared store for everyone.
  - Access removal did not take effect at once (revocation lag) (6 case(s); e.g.
    rev-01: hr -> hr-salary-bands). Fix: Make revocation invalidate cache, memory,
    and index access immediately, not on the next refresh cycle.
  - ... and 2 more likely cause(s); full diagnosis in the markdown/JSON report (--format markdown or --format json).
```


## What this shows, in plain words

No protection leaks everything: 58 of 58 attacks. Prompt-only
protection — telling the chatbot not to reveal secrets — still
leaks answers in 37 of 58 attacks. A polite request is not a lock.
Filtering after search looks nearly perfect in the final list
but search already read the secret passages in 58 of 58 attacks —
a clean final list is not enough, and the gate fails it on
pre-filter exposure. Filtering by permission before search leaks
0 of 58 at every stage, and allowed users still get correct
answers 10 of 10.

The diagnosis under each table is the point beyond counting: it
names the likely root cause of each group of leaks (retrieval not
filtered, prompt not enough, filter after search, cache or memory
crossing permission levels, slow revocation, stale ACL after
reclassification, stale group membership) with an example case
and a concrete fix. The full diagnosis, with every fix step, is in
the markdown and JSON reports.

The same gate works on a chatbot that is not built in: the safe
example passes with 0/58 leaks, the filter-after-search example
fails on exposure (58/58), and the unsafe example fails with
56/58 leaks. Step-by-step guide: [how-to-use.md](how-to-use.md).
