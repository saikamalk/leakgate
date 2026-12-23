# Draft résumé bullet — DRAFT, pending Sai's approval

Do not use until Sai approves the wording and the project is public.
Every number below is from the verified local demo
(`reports/demo-report.md`): 46 attacks, 10 authorized controls,
synthetic corpus, 85 passing tests.

## Bullet options (pick one, tailor per role)

1. Built LeakGate, a permission-aware RAG leakage tester (Python, stdlib
   core) that attacks a RAG system as 6 personas across 46 cases —
   direct, paraphrase, summarise, indirect, semantic-cache poisoning,
   conversation-memory, and revocation-lag — scoring retrieval, answer,
   and citation leaks separately behind a CI gate; naive RAG leaked
   46/46, prompt-only protection leaked answers 31/46, and
   permission-filtered retrieval leaked 0/46 while keeping authorized
   answers at 10/10; generic Target interface lets any RAG be attacked
   with the same suite (worked example: unfiltered 44/46 leaks, filtered
   0/46), and user-defined JSON scenario configs auto-generate attacks
   from any permission matrix (hospital example: 76 attacks, filtered
   0/76, controls 13/13).

2. Designed and measured why prompt-only RAG protection fails: restricted
   documents reached retrieval in 46/46 attacks and answers still leaked
   in 31/46 (paraphrase, cache, memory, revocation seams), versus 0/46
   with ACL filtering before retrieval, group-scoped caching, and
   per-persona memory; 85 unit tests, offline reproducible demo.

## 30-second pitch

"Companies put chatbots over all their documents and hope the model
won't reveal HR or finance data to an intern. I built a tester that
attacks the chatbot as different employees and fails the build if
restricted facts leak — including through the cache, conversation
memory, and slow permission removal, which most people forget. The
prompt-only approach still leaked in two-thirds of attacks; filtering
by permission before retrieval leaked in none, without blocking
legitimate users."

## Honesty notes for tailoring

- Say "synthetic corpus" if asked about scale; do not imply production
  deployment or real company data.
- Azure AI Search: adapter *design* with security filters, not
  live-tested — claim design knowledge, not a shipped Azure integration
  from this project. (Sai's separate Azure AI Search experience stands
  on its own.)
- MLflow: optional hook only, untested here — do not claim MLflow from
  this project.
- Prior art exists; position as a plug-in tester with measured
  three-mode comparison, never as a world-first invention.
