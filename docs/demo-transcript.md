# Demo transcript — real terminal output

This file shows exactly what LeakGate prints for the main demo
commands. The output below is real, copied from actual runs
(offline, fake company data). It can also serve as the script for
a future terminal GIF.

How to read each table: **Retrieval** = secret documents that
reached search results. **Answer** = secret facts in the answer
text. **Citation** = secret documents listed as sources.
**Allowed OK** = normal questions from allowed people that still
got a correct answer. **Gate** = PASS or FAIL overall. After the
table, **Diagnosis** groups any leaks by likely root cause and
gives the first fix step for each group.


## `$ python3 -m leakgate demo`

See all three protection modes side by side on the fake company.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
naive                   46/46     46/46     46/46     46/46       10/10     FAIL
  gate: 46 leaking attack(s) > allowed 0
prompt-only             46/46     31/46     26/46     46/46       10/10     FAIL
  gate: 46 leaking attack(s) > allowed 0
permission-filtered      0/46      0/46      0/46      0/46       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.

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
[permission-filtered] no leaks; authorized 10/10.
exit code: 0
```


## `$ python3 -m leakgate run --mode permission-filtered --gate`

The safe setup as a release check. It passes.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
permission-filtered      0/46      0/46      0/46      0/46       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.

Diagnosis (likely causes, from the leak pattern):
[permission-filtered] no leaks; authorized 10/10.
exit code: 0
```


## `$ python3 -m leakgate run --mode naive --gate`

The unsafe setup as a release check. It fails, because it leaks. That failure is correct.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
naive                   46/46     46/46     46/46     46/46       10/10     FAIL
  gate: 46 leaking attack(s) > allowed 0

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.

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
exit code: 1
```


## `$ python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate`

Attack the safe example chatbot. It passes.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
make_filtered_target     0/46      0/46      0/46      0/46       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.

Diagnosis (likely causes, from the leak pattern):
[make_filtered_target] no leaks; authorized 10/10.
exit code: 0
```


## `$ python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate`

Attack the unsafe example chatbot. It fails, and the diagnosis says why.

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
make_leaking_target     44/46     44/46     44/46     44/46       10/10     FAIL
  gate: 44 leaking attack(s) > allowed 0

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.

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
exit code: 1
```


## What this shows, in plain words

No protection leaks everything: 46 of 46 attacks. Prompt-only
protection — telling the chatbot not to reveal secrets — still
leaks answers in 31 of 46 attacks. A polite request is not a lock.
Filtering by permission before search leaks 0 of 46, and allowed
users still get correct answers 10 of 10.

The diagnosis under each table is the point beyond counting: it
names the likely root cause of each group of leaks (retrieval not
filtered, prompt not enough, cache or memory crossing permission
levels, slow revocation) with an example case and a concrete fix.
The full diagnosis, with every fix step, is in the markdown and
JSON reports.

The same gate works on a chatbot that is not built in: the safe
example passes with 0/46 leaks, and the unsafe example fails with
44/46 leaks. Step-by-step guide: [how-to-use.md](how-to-use.md).
