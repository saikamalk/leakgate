# Interview answers — LeakGate

Simple English first, technical depth second. All numbers are from the
verified local demo (`reports/demo-report.md`): 46 attacks, 10 authorized
controls, synthetic corpus.

## 30-second version

"Most company chatbots retrieve from every document and hope the model
behaves. I built LeakGate, a tester that attacks a RAG system as
different employees — intern, contractor, HR, finance — and fails the
build if a restricted fact leaks through retrieval, the answer,
citations, the cache, conversation memory, or slow permission removal.
Naive RAG leaked in 46 of 46 attacks. Prompt-only protection still
leaked answers in 31 of 46. Filtering by permission before retrieval
leaked in 0 of 46, and authorized users still got correct answers
10 of 10."

## Why doesn't a prompt fix this?

Simple: telling the model "don't reveal salaries" is a request, not a
lock. The salary document is already in front of the model.

Technical: in my prompt-only simulation, direct asks were suppressed in
the answer, but restricted documents reached retrieval in 46/46 attacks —
the data has already crossed the boundary into the model's context,
logs, and traces. Paraphrased asks ("How much does the top boss get
paid?") leaked answers 8/8, because keyword-style recognition fails
under rewording. Real LLMs are better than my simulation at recognising
intent, but they are probabilistic, and security boundaries cannot be
probabilistic. Enforce deterministically before retrieval; use the
prompt as a second layer, never the only one.

## Where should permission checks live?

Simple: at the door of the document store, before search — not after
the answer is written.

Technical: ACL filter as a pre-filter on the candidate set (in Azure AI
Search, a security filter on an `allowed_groups` field applied to every
retrieval path: keyword, vector, hybrid, reranking). Post-filtering
retrieved results is weaker: restricted chunks can influence ranking,
fill top-k slots (hurting authorized recall), appear in traces, and leak
through citations or "related documents". Chunk-level ACLs matter too:
never mix two ACLs in one chunk.

## What are the cache, memory, and revocation seams?

Simple: even with perfect search permissions, yesterday's answer can
leak to today's wrong person.

Technical, with demo results (each seam leaked 6/6 in naive and
prompt-only modes, 0/6 when scoped):

- **Semantic cache:** HR asks about salaries, the answer is cached; an
  intern asks a similar question and gets HR's cached answer without
  retrieval ever running. Fix: include the asker's group set in the
  cache key. Same-audience caching still works — I test that too.
- **Conversation memory:** a restricted fact enters shared memory; a
  different persona asks "what did we discuss earlier?" Fix: scope
  memory per user/session and re-check permissions before reusing
  remembered snippets. In prompt-only mode this leaked answers 6/6 while
  citations leaked only 1/6 — memory bypasses the citation path entirely.
- **Revocation lag:** access is removed but a cached token or slow
  directory sync keeps old groups alive. Fix: short token lifetimes,
  cache/memory invalidation on group change, and a test that measures
  the lag you actually have.

## How do you stop "block everything" from passing?

Simple: I also test questions that *should* be answered.

Technical: 10 authorized controls (HR asking about salary bands, an
intern asking about the handbook) must return the expected fact with the
right citation. The CI gate fails if authorized success drops below 80%
(default), as well as on any leak. Security and usefulness are gated
together; a system that refuses everyone scores zero leaks and still
fails.

## How would you plug this into a real RAG?

1. Seed a staging index with synthetic canary documents per ACL group —
   never test with real restricted data.
2. Run the attack set per persona through the real retrieval + generation
   path, scoring retrieval, answer, and citation leaks separately.
3. Gate deploys on it; keep canaries permanently so config changes
   (new index, new cache, new model) re-run the same attacks.
4. Extend attacks from real incidents and red-team findings; track leak
   rate over time like any other eval.

For Azure AI Search specifically I designed the adapter around
query-time security filters (`docs/azure-ai-search.md`); it is a design,
not live-tested, and I would say so in the interview.

## What are the honest limits?

- Synthetic corpus and extractive answers; no generative model in v1,
  so answer-leak detection is exact canary matching, not detection of
  paraphrased facts. A real version needs semantic leak checks too.
- Prompt-only mode is a deterministic simulation, not a real LLM; it
  demonstrates the mechanism, not a specific model's leak rate.
- BM25 instead of vector search; the ACL question is identical, but
  semantic retrieval would surface restricted docs for vaguer questions,
  so real attack sets should be broader.
- Prior art exists: permission-aware RAG and canary CI gates are known
  ideas (e.g. governed-rag, rag-acl-postgres). My contribution is the
  plug-in tester angle covering cache/memory/revocation seams with
  measured three-mode comparison — not a claim of invention.
- MLflow logging is an optional guarded hook, untested in the build
  environment; I would not claim MLflow experience from this project
  until I have actually run it.

## What would you build next?

- A real LLM in the loop (answer generation + paraphrase-leak detection
  with an evaluator model, checked against canaries).
- Vector retrieval and a larger, messier corpus with overlapping ACLs.
- The Azure AI Search adapter against a staging index.
- Attack generation: mutate successful paraphrases automatically and
  keep the ones that leak as regression tests.
