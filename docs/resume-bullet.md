# Draft résumé bullet — DRAFT, waiting for Sai's approval

This file holds draft wording for Sai's résumé. **Do not use it
until Sai approves the wording and the project is public.**

Every number is from the verified demo
([../reports/demo-report.md](../reports/demo-report.md)): 58 attacks,
10 allowed questions, fake company data, 186 passing tests.
Real-LLM measured run (Azure OpenAI `gpt-4.1-mini-2025-04-14`,
24 Dec 2026, temperature 0) completed: prompt-only answer leaks
30/58, citation leaks 30/58, exposure/retrieval 58/58;
permission-filtered 0/58 on every channel and gate PASS; allowed
questions 9/10 in both modes. Saved answers re-scored offline
24 Dec 2026 with number-format-normalised canary matching
(originally exact-matched at 14/58 answer leaks, allowed 6/10;
no new model calls).

## Option 1 — full version, for AI Engineer roles

> Built LeakGate, a permission-aware RAG leakage tester (Python,
> standard-library core) that attacks a document chatbot as
> 6 personas across 58 cases — direct, paraphrase, summarise,
> indirect, cache, conversation-memory, revocation, and stale-ACL
> lifecycle (document reclassification, group-membership removal)
> — scoring retrieval, answer, and citation leaks separately
> behind a CI gate; naive RAG leaked 58/58, prompt-only protection
> leaked answers 37/58, post-filtering gave a nearly clean final
> list but 58/58 pre-filter exposure (search/reranker read
> restricted passages before filtering) and failed the gate, and
> permission-filtered retrieval leaked 0/58 while keeping
> authorized answers at 10/10.
> Any RAG can be attacked with the same suite through a Python
> target interface or a no-code HTTP config (worked example:
> unfiltered 56/58 leaks, filtered 0/58); `leakgate init` creates a
> starter scenario with canaries planted, and user-defined JSON
> scenario configs auto-generate attacks from any permission matrix
> (hospital example: 204 attacks, filtered 0/204, controls 15/15).
> Reports include a diagnosis grouping leaks by likely root cause
> with fix steps.

## Option 2 — shorter version, about the lesson

> Designed and measured why prompt-only RAG protection fails:
> restricted documents reached retrieval in 58/58 attacks and answers
> still leaked in 37/58 (paraphrase, cache, memory, revocation, and
> stale-ACL lifecycle), versus 0/58 with ACL filtering before
> retrieval, group-scoped caching, and per-persona memory;
> filtering only after search also failed, on 58/58 pre-filter
> exposure despite a nearly clean final list; 186 unit tests,
> offline reproducible demo.

Pick one. Shorten further if the résumé needs the space. Keep the
numbers exactly as they are — they are measured, not rounded up.

## The 30-second spoken pitch

> "Companies put chatbots over all their documents and hope the
> model will not reveal HR or finance data to an intern. I built a
> tester that attacks the chatbot as different employees and fails
> the build if restricted facts leak — including through saved
> answers, chat memory, slow permission removal, and stale
> permissions after documents are restricted or people leave
> groups, which most
> people forget. The prompt-only approach still leaked answers in
> about two-thirds of attacks, and filtering only after search
> still let search read every restricted passage. Filtering by
> permission before search leaked in none, without blocking
> legitimate users."

## Honesty rules when tailoring

- Say "synthetic corpus" (fake data) if asked about scale. Do not
  imply a production deployment or real company data.
- Azure AI Search: this project has an adapter **design** with
  security filters, not tested live. Claim design knowledge from
  this project, not a shipped Azure integration. Sai's separate
  Azure AI Search experience stands on its own.
- MLflow: optional logging extra only, untested here. Do not claim
  MLflow experience from this project.
- Prompt-only mode in the demo is a simple simulation, not a real
  AI model. Say so if asked how the 37/58 number was produced, and
  give the measured real-model numbers separately (30/58 answer,
  30/58 citation, 0/58 filtered and gate PASS, allowed 9/10;
  one model, one run, temp 0; answers re-scored offline with
  number-format-normalised matching).
- Attack sentences follow fixed patterns, not AI-written attacks.
- Prior art exists. Position LeakGate as a plug-in tester with a
  measured four-mode comparison. Never as a world-first invention.
- Pre-filter exposure needs `candidate_ids` from the target; without
  them that stage is "not measured", never passed. Say so if asked
  what the tester cannot see.
- Lifecycle tests check the effect through target hooks; they do
  not test an identity-provider or vector-store sync job itself.
  Say so if asked.
