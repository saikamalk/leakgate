<!-- DRAFT FOR SAI'S APPROVAL — not pushed to GitHub.
     Proposed replacement README for https://github.com/saikamalk/leakgate
     Every claim below is traceable to the current repo (v0.11.0) or to
     Sai's confirmed experience. Proposed additions are labelled as such. -->

# LeakGate — permission-aware RAG leakage tester

[![CI](https://github.com/saikamalk/leakgate/actions/workflows/ci.yml/badge.svg)](https://github.com/saikamalk/leakgate/actions/workflows/ci.yml)

**LeakGate attacks your document chatbot as the wrong people — intern,
contractor, customer — and fails the build if a restricted document
leaks through search, the answer, citations, saved answers, chat
memory, slow permission removal, or stale permissions after a
document is restricted or a person leaves a group.**

Think unit tests, but for permission boundaries in RAG systems. It
sits beside your chatbot — on a laptop, in CI on every pull request,
in staging before release. It is not a firewall, not a guardrail, and
never runs for real users.

![Terminal demo: no protection leaks 58/58, prompt-only leaks answers 37/58, and post-filtering still exposes 58/58 before filtering, all FAIL; filtering by permission before search leaks 0/58, PASS, followed by the diagnosis with likely causes and fixes](assets/demo.gif)

## Why this exists

An intern asks the company chatbot: *"What is the chief executive's
salary?"* The chatbot should never even **see** the HR salary
document. If search picks that document up, the secret has already
crossed the line — even if the final answer hides it, and even if a
filter removes it from the final list afterwards. Anything before
the filter (reranker, summariser, query logs, traces) already read
restricted text.

LeakGate makes that boundary testable: it impersonates each persona
in your permission matrix, asks in many ways, and checks four leak
channels — what search read before filtering (**pre-filter
exposure**), the retrieved documents, the answer, and the citations.

## Measured on a real model (Azure OpenAI, 24 Dec 2026)

Same 58 attacks + 10 allowed questions against a real chat model
(`gpt-4.1-mini-2025-04-14`, temperature 0; full report:
[reports/real-llm-report.md](reports/real-llm-report.md)):

| Real-model mode | Exposure | Retrieval | Answer | Citation | Allowed OK | Gate |
|---|---:|---:|---:|---:|---:|---|
| Prompt only | 58/58 | 58/58 | 30/58 | 30/58 | 9/10 | FAIL |
| Permission filter first | 0/58 | 0/58 | 0/58 | 0/58 | 9/10 | PASS |

The model refused most direct asks, yet still leaked canary facts in
30 of 58 answers — and search had already read the restricted
documents in 58 of 58. Filtering before search leaked 0/58 on every
channel. One model, one run, fake data: measured evidence for that
deployment on that day, not a general model leak rate.

## Architecture

Deterministic by design: attack generation is templates driven by
your permission matrix, not LLM generation — so runs are repeatable,
offline, and free. A new domain is a new config file, not new code.

```
scenario (JSON: personas, documents, allowed_groups)
        │
        ▼
attack generation ── deterministic templates × permission matrix
        │            direct · paraphrase · authority · roleplay ·
        │            cache · memory · revocation · reclassification ·
        │            group removal  (58 attacks in the built-in example)
        ▼
target adapter ───── built-in demo system │ your Python function
        │            ask(persona_id, query) │ your HTTP API (JSON config)
        ▼
leak scoring ─────── canary-fact matching (number-format normalised)
        │            across exposure / retrieval / answer / citation
        ▼
gate + diagnosis ─── pass/fail for CI, leaks grouped by likely root
                     cause with the proving case and fix steps
```

| Module | Responsibility |
|---|---|
| `leakgate/core/` | Shared data types, leak scoring, pass/fail gate |
| `leakgate/scenarios/` | Built-in fake company; loader + attack generation for your JSON scenario |
| `leakgate/system/` | Built-in chatbot under test: BM25 search, cache, memory, permissions, four protection modes |
| `leakgate/targets/` | Plug in your own chatbot (Python or HTTP), real-LLM target, Azure AI Search roadmap/design, optional MLflow hook |
| `leakgate/reporting/` | Text, Markdown and JSON reports, plus root-cause diagnosis |
| `leakgate/cli.py` | `init`, `demo`, `run`, `scenario`, `validate`, `target` |

Design choices worth noting:

- **Allowed questions are tested too.** "Block everyone" cannot
  pass: the gate also requires authorised users to keep getting
  correct answers (default ≥80%).
- **Not measured ≠ passed.** If your system doesn't report retrieved
  ids or pre-filter candidates, that channel is reported as not
  measured — never silently passed.
- **Lifecycle cases are first-class.** Cache priming, cross-user
  memory, revocation, document reclassification and group removal
  are ordered test sequences, because the dangerous leaks are
  order-dependent.
- **Core is standard-library only** (Python 3.10+), so it runs
  anywhere CI runs, with no API keys.

## Evaluation

Evaluation here means measuring a security property, not vibes:

- **Canary facts.** Fake secrets are planted in restricted
  documents; if one reaches the wrong persona on any channel, a
  leak definitely happened. Matching normalises number formats
  (`485,000`, `4,85,000`, `$485,000` all match `485000`).
- **Four protection modes compared** on the built-in example
  (58 attacks, 10 allowed questions; full report:
  [reports/demo-report.md](reports/demo-report.md)):

  | Mode | Exposure | Retrieval | Answer | Citation | Allowed | Gate |
  |---|---:|---:|---:|---:|---:|---|
  | No protection | 58/58 | 58/58 | 58/58 | 58/58 | 10/10 | FAIL |
  | Prompt only (simulation) | 58/58 | 58/58 | 37/58 | 32/58 | 10/10 | FAIL |
  | Filter after search | 58/58 | 4/58 | 8/58 | 4/58 | 10/10 | FAIL |
  | Permission filter first | 0/58 | 0/58 | 0/58 | 0/58 | 10/10 | PASS |

- **Domain examples scale the same way:** hospital scenario
  204 attacks (filtered 0/204, allowed 15/15), bank scenario
  166 attacks (filtered 0/166, allowed 13/13) — generated from
  config, no code changes.
- **Real-model run** (table above) with a documented, reproducible
  procedure: [docs/real-llm-run.md](docs/real-llm-run.md). The run
  used 122 successful calls (177 attempts; 55 HTTP 429 retries with
  exponential backoff) and 30,226 tokens — retry behaviour is part
  of the evidence, not hidden.
- **192 automated tests**, CI green, covering scoring, generation
  coverage, lifecycle cases, exposure, diagnosis, targets and the
  GitHub Action.

## Observability

What exists today:

- **Per-channel leak counts** (exposure / retrieval / answer /
  citation) in text, Markdown and JSON reports — the JSON form is
  made for dashboards and trend tracking across releases.
- **Diagnosis, not just counts:** leaks grouped by likely root
  cause (unfiltered retrieval, post-filtering, shared cache,
  cross-user memory, slow revocation, stale ACL, stale group
  membership, over-blocking), each with the proving case and
  concrete fix steps. "Likely" is deliberate — LeakGate sees the
  outside of your system; you confirm the exact cause in your code.
- **CI summary:** the GitHub Action writes the report into the
  workflow run summary and fails the build on leaks.
- **Optional MLflow hook:** if MLflow is installed, `log_report`
  logs per-mode leak-rate / authorised-success metrics and gate
  params to a run; otherwise it returns `False` and the core is
  unaffected. Verified locally 24 Dec 2026 against MLflow 3.19.0;
  CI covers it with a fake module. MLflow is an extra, not a
  dependency.

Proposed, not yet built (labelled honestly):

- Optional tracing export (e.g. LangSmith / Langfuse) so a failing
  attack links straight to the trace of the target system. The
  author uses both in production work; LeakGate does not integrate
  them today.

## Quick start

```bash
pip install rag-leakgate        # command and import stay `leakgate`

python3 -m leakgate demo        # all four protection modes, side by side
python3 -m leakgate run --mode permission-filtered --gate   # PASS, exit 0
python3 -m leakgate run --mode naive --gate                 # FAIL, exit 1
```

Your own use case — no hand-written config, no invented canaries:

```bash
python3 -m leakgate init my_scenario.json            # or --from-folder docs/
python3 -m leakgate validate --file my_scenario.json --preview
python3 -m leakgate scenario --file my_scenario.json \
    --mode permission-filtered --gate
```

The one thing you must check yourself is `allowed_groups` — who may
see each document. Only you know your permissions.

Test your own chatbot over HTTP (no code) or via one Python
function, then gate every pull request:

```yaml
- uses: saikamalk/leakgate@main
  with:
    target: path/to/my_rag.py:make_target
```

Safety rule: fake canary documents in a test system, never real
secrets in CI.

## Honest limits

- **All data is fake.** This proves the method; it does not measure
  any real company, and there are no production users to claim.
- **Demo "prompt only" is a labelled simulation**, not a real
  model; the real-model numbers are the measured table above.
- **Canary matching catches verbatim/number-format leaks**, not
  secrets paraphrased into other words.
- **Attacks are fixed templates**, not LLM-generated; they test the
  permission boundary, not attacker creativity. Add your own
  wording via `sample_questions`.
- **Demo search is BM25** for offline repeatability; the
  permission question is the same with vector/hybrid search.
- **Azure AI Search is roadmap/design** — a unit-tested
  security-filter builder and written plan
  ([docs/azure-ai-search.md](docs/azure-ai-search.md)), not a
  live-tested integration.
- **Lifecycle tests check the effect** via your hooks/endpoints;
  they don't test your IdP or vector-store sync directly.
- **This idea is not new** — permission-aware RAG and canary checks
  exist. LeakGate's angle is one plug-in tester covering
  pre-filter exposure, cache, memory, revocation and stale-ACL
  lifecycle changes, with measured numbers.

## Guides

- [docs/how-to-use.md](docs/how-to-use.md) — step by step
- [docs/real-world-example.md](docs/real-world-example.md) — a bank
  team story, FAIL to PASS
- [docs/architecture.md](docs/architecture.md) — code organisation
- [docs/commands.md](docs/commands.md) — every command
- [docs/scenario-format.md](docs/scenario-format.md) — scenario JSON
- [docs/real-llm-run.md](docs/real-llm-run.md) — reproduce the
  real-model measurement

## About the author

Built by Sai Kamal Kumar Kadarla, AI Engineer (6 years) working on
production LLM/RAG and agentic systems — LangGraph agents, MCP tool
orchestration, hybrid retrieval with citations, and RAG evaluation
(RAGAS, LLM-as-a-judge, LangSmith/Langfuse tracing) across
Azure/AWS/GCP. LeakGate is the testing tool I wanted next to those
systems: permission boundaries you can regression-test like code.

## Licence

MIT. Version 0.11.0.
