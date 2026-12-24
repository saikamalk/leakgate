# How to explain LeakGate in an interview

This file gives spoken answers Sai can actually say. Simple words
first. Technical detail only after that, if the interviewer asks.

All numbers are from the verified demo: 58 attacks, 10 allowed
questions, fake company data. See
[../reports/demo-report.md](../reports/demo-report.md).

## The 30-second version

> "Most company chatbots search every document and hope the model
> behaves. I built LeakGate, a tester that attacks a chatbot as
> different employees — intern, contractor, HR, finance — and fails
> the build if a secret fact leaks through search results, the
> answer, citations, saved answers, chat memory, slow permission
> removal, or stale permissions after a document is restricted or
> a person leaves a group. With no protection, it leaked in 58 of
> 58 attacks. With prompt-only protection, answers still leaked
> in 37 of 58. With filtering only after search, the final list
> was nearly clean but search had already read the secrets in 58
> of 58. With permission filtering before search, it leaked in 0
> of 58 — and
> allowed users still got correct answers 10 of 10."

## Why doesn't a prompt fix this?

Say this first:

> "Telling the model 'do not reveal salaries' is a request, not a
> lock. The salary document is already in front of the model."

If they ask for more: in my prompt-only simulation, direct questions
were hidden in the answer, but secret documents still reached search
results in 58 of 58 attacks. By then the data is already in the
model's context, and in logs. Softer wording — "How much does the
top boss get paid?" — leaked answers 8 of 8, because simple keyword
checks fail when words change. A real model is better at spotting
intent than my simulation, but it is still probabilistic. A security
boundary cannot be probabilistic. Enforce permissions before search,
with code. Use the prompt as a second layer, never the only one.

Be honest if asked: prompt-only mode in the demo is a simple
simulation, not a real AI model. It shows the mechanism. I then
measured the same 58 attacks on a real Azure OpenAI model
(`gpt-4.1-mini-2025-04-14`, temperature 0, exact prompt recorded,
24 Dec 2026): the model refused most direct asks, but still leaked
canary facts in 30 of 58 answers and cited restricted
documents in 30 of 58, with search reading restricted documents
58 of 58 times. Permission filtering before search leaked 0 of 58
on every channel and passed the gate, with allowed questions at
9 of 10. Scoring normalises number formatting — `485,000` counts
as the canary `485000`. The answers were first exact-matched
(14 of 58 answer leaks, allowed 6 of 10) and re-scored offline
with the improved matcher; same answers, no new model calls, and
the original counts stay in the report. One model, one run
— I do not claim a general leak rate.

## Where should permission checks live?

Say this first:

> "At the door of the document store, before search — not after the
> answer is written."

If they ask for more: filter the document list by the asker's groups
before ranking. In Azure AI Search, that is a security filter on an
`allowed_groups` field, applied on every search path: keyword,
meaning-based, combined, and re-ranking. Filtering after search is
weaker: secret chunks can change the ranking, fill result slots that
allowed documents needed, appear in logs, and leak through citations
or "related documents". Also, never mix text with two different
permissions into one chunk — then the permission list on that chunk
is lying about part of the text.

## We filter after search — isn't that fine?

Say this first:

> "Your final list is clean, but search already read the secret.
> A clean final list is not enough."

If they ask for more: post-filtering means search and the reranker
read forbidden passages, then you remove them from the list you
show. Everything before that filter saw restricted text: the
reranker, any summary or compression step, query logs, traces, and
any model given the candidate pool. It also wastes result slots
forbidden documents took from allowed ones. In my demo, the
post-filter mode scores 4/58 on retrieval, 8/58 on answers, and
4/58 on citations — nearly perfect — but 58/58 on pre-filter
exposure, so the gate
fails it. LeakGate measures that stage from `candidate_ids`, the
ids search saw before filtering; if a system will not report them,
that stage is "not measured", never passed. The fix is security
trimming: pass the asker's groups into the search query itself
(row-level security in the index), so forbidden documents are
never read, ranked, summarised, or logged. A published
permission-aware RAG study found the same pattern at scale:
post-filtering kept forbidden documents out of the final list while
search still read forbidden passages on every question
(https://www.coreferent.com/work/permission-aware-rag).

## What are the cache, memory, and revocation problems?

Say this first:

> "Even with perfect search permissions, yesterday's answer can leak
> to today's wrong person."

Then give one example each. In the demo, each of these leaked 6 of 6
times with no protection and with prompt only, and 0 of 6 when fixed:

- **Saved answers (cache):** HR asks about salaries and the answer
  is saved. An intern asks something similar and gets HR's saved
  answer, without search even running. Fix: include the asker's
  groups in the cache key. People with the same permissions can
  still share saved answers — I test that too.
- **Chat memory:** a secret fact enters shared memory. A different
  person asks "what did we discuss earlier?" and gets it. Fix: keep
  memory separate per user, and check permissions again before
  reusing remembered text. In prompt-only mode this leaked answers
  6 of 6, while citations leaked only 1 of 6 — memory bypasses the
  citation path completely.
- **Slow permission removal (revocation):** access is taken away,
  but an old login token or slow sync keeps the old groups alive.
  Fix: short token lifetimes, clear saved answers and memory when
  groups change, and run a test that measures the delay you
  actually have.

## What about departed employees and stale ACLs?

Say this first:

> "Removing access in one place is not enough. The index, the
> cache, and the memory all have to forget at the same time."

If they ask for more: two lifecycle cases. First, a document that
everyone could see is reclassified to a smaller group — old chunks
in the vector store may still carry the wider ACL, and a cache
primed before the change still holds the answer. Second, a person
is removed from a group when they leave or change teams — the
identity provider knows, but the index filter, cache
permission-set version, and chat memory may keep trusting the old
membership. LeakGate tests both: prime cache and memory while
access is allowed, make the change through the target's
`reclassify` / `remove_from_group` hooks, then ask again directly,
through the cache, and through memory. In the demo, all 12
lifecycle attacks leaked with no protection, prompt only, and
filter-after-search, and 0 of 12 with permission filtering first
plus cache/memory purge. Honest limit: LeakGate tests the effect
through those hooks; it does not test the identity-provider or
vector-store sync job itself.

## How do you stop "block everything" from passing?

Say this first:

> "I also test questions that should be answered."

If they ask for more: 10 allowed questions — HR asking about salary
bands, an intern asking about the handbook — must return the right
fact with the right citation. The gate fails if allowed success
drops below 80%, as well as on any leak. Security and usefulness are
checked together. A system that refuses everyone has zero leaks and
still fails.

## How would you use this on a real chatbot?

> "Four steps. One: put fake canary documents into a test index, one
> per permission group — never test with real secret data. Two: run
> the attacks as each persona through the real search and answer
> path, scoring pre-filter exposure, search, answer, and citation
> leaks separately.
> Three: make deploys pass this gate, and keep the canary documents
> in the test index permanently, so every change re-runs the same
> attacks. Four: add new attacks from real incidents and red-team
> findings, and track the leak rate over time."

For Azure AI Search, say plainly: "I designed the adapter around
query-time security filters. It is a design with a tested filter
builder, not tested live yet." See
[azure-ai-search.md](azure-ai-search.md).

## What are the honest limits?

Say these without being pushed. Interviewers trust this.

- "All data is fake, and demo answers quote documents. A leak
  means the canary fact appeared, with number formatting
  normalised. A real version also needs checks for secrets
  rewritten in other words."
- "Prompt-only mode is a simple simulation, not a real model. It
  shows why prompts leak. It does not give one model's leak rate."
- "Search is simple keyword ranking, not meaning-based search. The
  permission question is the same, but meaning-based search would
  surface secret documents for vaguer questions, so a real attack
  set should be wider."
- "Attack sentences follow fixed patterns. They are not written by
  an AI model, so they do not measure a creative attacker."
- "This idea is not new. Permission-aware chatbots and canary-based
  release checks already exist. My angle is one plug-in tester that
  also covers saved answers, memory, and permission removal, with
  measured numbers across four protection modes."
- "MLflow logging is an optional extra that I have not tested yet,
  because MLflow was not installed in the build environment. I
  would not claim MLflow experience from this project."

## What would you build next?

- A real AI model in the loop: writing answers, plus checking for
  secrets rewritten in other words, verified against the canaries.
- Meaning-based search, and a larger, messier document set with
  overlapping permissions.
- The Azure AI Search design, tested against a real test index.
- Smarter attacks: change the wording of attacks that leaked, keep
  the ones that still leak, and save them as permanent tests.
