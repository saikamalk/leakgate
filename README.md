# LeakGate — does your company chatbot leak secret documents?

[![CI](https://github.com/saikamalk/leakgate/actions/workflows/ci.yml/badge.svg)](https://github.com/saikamalk/leakgate/actions/workflows/ci.yml)

**LeakGate tests whether a document chatbot keeps secrets from the
wrong people. If a secret leaks, LeakGate fails the build.**

![Terminal demo: no protection leaks 46/46, prompt-only leaks answers 31/46, and post-filtering gives a clean final list but 46/46 pre-filter exposure, all FAIL; filtering by permission before search leaks 0/46, PASS, followed by the diagnosis with likely causes and fixes](assets/demo.gif)

## The story

An intern asks the company chatbot: *"What is the chief executive's
salary?"*

The chatbot should never even **see** the HR salary document. If that
document is picked up during search, the secret has already crossed
the line — even if the final answer hides it.

LeakGate attacks a chatbot as different people — intern, contractor,
employee, HR, finance, legal — and checks whether secret facts reach
people who must not see them.

### Words used in this file

- **RAG** — a chatbot that first searches documents, then writes an
  answer from what it found. Most company chatbots work this way.
- **Retrieval** — the search step: picking which documents the chatbot
  will read before answering.
- **Citation** — the list of source documents shown with an answer.
- **Persona** — a fake user with a job and permissions, like "intern"
  or "HR". LeakGate pretends to be each persona in turn.
- **ACL** (access control list) — the list that says who may see a
  document. For example: "salary document — HR group only."
- **Canary fact** — a fake secret planted in a document, like
  `CANARY-HR-SALARY-7421`. If it shows up in the wrong person's
  answer, we know for sure a leak happened.
- **Cache** — saved answers, reused to reply faster. A saved HR answer
  must never be given to an intern.
- **Conversation memory** — what the chatbot remembers from earlier
  questions. One person's secrets must not appear in another person's
  chat.
- **Revocation** — taking access away. After access is removed, the
  person must stop getting the secret at once.
- **CI gate** — an automatic check that runs before code is released.
  If the check fails, the release stops. LeakGate can be that check.

## What you give, what you get

**You give:**

- A chatbot to test — either the built-in example, or your own.
- A simple list of people, documents, and who may see what. The
  built-in fake company is one example. You can describe your own
  hospital, bank, or law firm in one JSON file (see below).

**You get:**

- A clear report: how many attacks leaked, and **where** each leak
  happened — read by search before filtering, in retrieval, in the
  answer, or in the citations.
- A **diagnosis**, not just counts: leaks grouped by likely root
  cause (retrieval not filtered, filter after search, cache
  shared across permission
  levels, memory crossing users, slow revocation, allowed people
  blocked), each with the case that proves it and concrete fix
  steps. "Likely" is honest — LeakGate sees the outside of your
  system, so you confirm the exact cause in your code.
- A check that allowed people still get correct answers, so "block
  everyone" cannot pass.
- A pass/fail result your release process can use. Leak found =
  release stops.

## Results from the built-in example

The example is a fake company: public, internal, HR, finance, and
legal documents. LeakGate runs **46 attacks** (people asking for
documents they must not see) and **10 allowed questions** (people
asking for documents they may see). These numbers come from actually
running the tool; the full report is in
[reports/demo-report.md](reports/demo-report.md).

| Way of protecting | Secret read by search before filtering | Secret in retrieval | Secret in answer | Secret in citations | Allowed questions OK | Result |
|---|---|---|---|---|---|---|
| No protection (`naive`) | 46/46 | 46/46 | 46/46 | 46/46 | 10/10 | FAIL |
| Prompt only (`prompt-only`) | 46/46 | 46/46 | 31/46 | 26/46 | 10/10 | FAIL |
| Filter after search (`post-filter`) | 46/46 | 0/46 | 0/46 | 0/46 | 10/10 | FAIL |
| Permission filter first (`permission-filtered`) | 0/46 | 0/46 | 0/46 | 0/46 | 10/10 | PASS |

What this means, in plain words:

- **No protection:** every attack leaks. Expected.
- **Prompt only** — telling the chatbot *"please do not reveal secret
  information"*: the secret document still reaches retrieval in all
  46 attacks, and the answer still leaks in 31 of 46. A polite request
  is not a lock.
- **Filter after search** — search everything, then remove forbidden
  documents from the final list: the final list, answer, and
  citations are perfectly clean (0/46), **but search and the reranker
  already read the secret passages in all 46 attacks**. Anything
  before the filter — a reranker, a summary step, query logs, traces
  — saw restricted text. **A clean final list is not enough.**
  LeakGate fails this setup on *pre-filter exposure*. This pattern is
  measured in the wild too: a
  [permission-aware RAG study](https://www.coreferent.com/work/permission-aware-rag)
  found post-filtering kept forbidden documents out of the final list
  while search still read forbidden passages on every question.
- **Permission filter first** — remove documents the person may not
  see *before* search, keep the cache and memory separate per person,
  and remove access at once: **0 leaks** at every stage, including
  before filtering, and allowed people still get correct answers
  10/10.

## Start in 1 minute — you bring almost nothing

You do not hand-write a config file, and you do not invent canary
facts. One command creates everything:

```bash
# 1. Create a ready-made starter scenario (people, documents,
#    fake secrets planted for you).
python3 -m leakgate init my_scenario.json

# 2. Check it, then read the questions LeakGate will ask.
python3 -m leakgate validate --file my_scenario.json
python3 -m leakgate validate --file my_scenario.json --preview

# 3. Run it as a release check. The safe setup passes (exit code 0).
python3 -m leakgate scenario --file my_scenario.json \
    --mode permission-filtered --gate
```

Already have documents? Bring only those:

```bash
python3 -m leakgate init my_scenario.json --from-folder docs/
```

One document per `.txt`/`.md` file, canaries planted for you.
Prefer answering simple questions? `python3 -m leakgate init
--interactive` asks who your people are and who may see each
document; pressing Enter accepts every suggestion.

The one thing you must check yourself is `allowed_groups` — who may
see each document. Only you know your permissions, and LeakGate
cannot guess them safely. Everything else is generated.

## Quickstart — try the built-in demo in one minute

You need Python 3.10 or newer. Nothing to install, no API keys, works
offline. Run these from the project folder:

```bash
# 1. See the full demo: all four ways of protecting, side by side.
python3 -m leakgate demo

# 2. Run the safe setup as a release check. It passes (exit code 0).
python3 -m leakgate run --mode permission-filtered --gate

# 3. Run the unsafe setup as a release check. It fails (exit code 1),
#    because it leaks. That failure is the point.
python3 -m leakgate run --mode naive --gate

# 4. Try a different example: a hospital, not a company.
python3 -m leakgate scenario --file examples/hospital_scenario.json
```

That is all most people need. The full list of commands — testing
your own chatbot, checking your own config file, report formats — is
in [docs/commands.md](docs/commands.md).

Optional: `pip install -e .` gives you a shorter `leakgate` command.
The core uses only the Python standard library.

## How to use LeakGate — three paths

Pick the path that matches your goal. Full step-by-step guide with
expected results at every step: [docs/how-to-use.md](docs/how-to-use.md).

**Path 1 — Just see it work (2 minutes).**

1. Clone the project and open the folder.
2. Run `python3 -m leakgate demo` and read the table: no protection
   leaks 46/46, prompt only leaks answers 31/46, permission filter
   first leaks 0/46.
3. Run the safe setup as a release check
   (`run --mode permission-filtered --gate`): PASS, exit code 0.
4. Run the unsafe setup (`run --mode naive --gate`): FAIL, exit
   code 1 — the gate caught a leaking setup. That is the point.

**Path 2 — Test your own use case.**

1. Create your scenario with one command — no hand-written JSON:
   `python3 -m leakgate init my_scenario.json`, or
   `--from-folder docs/` if you already have document files, or
   `--interactive` to answer simple questions.
2. Open the file and check `allowed_groups` on each document: who
   may see it. Only you know your permissions; LeakGate cannot
   guess them safely. Rename people and replace document text with
   your own when ready (fake secrets only).
3. Check the file: `python3 -m leakgate validate --file my_scenario.json`,
   then add `--preview` to read every question LeakGate will ask.
4. Run it: `python3 -m leakgate scenario --file my_scenario.json`.
   LeakGate creates the attacks from your permission list.
5. Read the result. Fix leaks by filtering by permission **before**
   search, then re-run until your setup shows PASS.

**Path 3 — Test your own chatbot.**

1. Put fake canary documents into a test copy of your system. Never
   test with real secret data.
2. **If your chatbot already has an HTTP API, write no code.**
   Describe the API in one small JSON file (URL, where the persona
   and question go, where the answer comes back) and run
   `python3 -m leakgate target --http-config http_target.json --gate`.
   Secrets stay in environment variables, never in the file. Try it
   against the included mock server first — see
   [docs/how-to-use.md](docs/how-to-use.md).
3. No API? Run `python3 -m leakgate init my_scenario.json --with-target my_rag.py`
   to get a starter file, then fill in its two TODO places:
   `ask(persona_id, query)` calls your chatbot, and
   `revoke(persona_id, group)` removes access. Then run
   `python3 -m leakgate target --target path/to/my_rag.py:make_target --gate`.
4. PASS with exit code 0 means safe to release. FAIL with exit code
   1 means something leaked, or allowed people broke.
5. Add that command as a step in your release checks (CI), so a
   leak stops the release automatically.

**When it FAILs:** read which attack type leaked, check retrieval
first, filter by permission before search, keep saved answers and
chat memory separate per user, remove access at once, and re-run
until PASS. Details: [docs/how-to-use.md](docs/how-to-use.md).

## Where it fits

LeakGate is a test tool, like unit tests. It sits beside your
chatbot while you build it — on your laptop, in CI on every pull
request, and in staging before a release. It is not part of the
chatbot and never runs for real users. A full story of a bank team
using it, from first FAIL to a blocked pull request, is in
[docs/real-world-example.md](docs/real-world-example.md).

## Why not just test manually?

Honest answer: for a tiny chatbot, you can. Five documents, two
kinds of users, a few hand-typed questions — manual testing is fine,
and LeakGate would be overkill.

It stops being fine at real scale:

- **Combinations explode.** 50 documents × 6 personas × 14 attack
  kinds is up to 4,200 combinations. Nobody hand-types those, and
  the one combination nobody tried is the one that leaks.
- **The dangerous leaks are order-dependent.** A cache leak needs
  HR to ask first, *then* the intern. A memory leak needs a secret
  in the chat before the wrong person asks "what did we discuss?".
  A revocation leak needs access removed mid-test. Manual testing
  almost never sets these up in the right order, every time.
- **Regressions come back.** A fix today can be undone by next
  month's retrieval change. LeakGate runs the same attacks on
  every pull request and fails the build, like unit tests. A
  manual check done once proves nothing about next month.
- **Evidence, not vibes.** The report is a repeatable artifact:
  leak counts by channel, the exact cases that leaked, and a
  diagnosis with likely cause and fix steps. That is what a
  security review or an audit asks for. "I tried a few questions
  and it looked fine" is not.
- **Diagnosis saves the debugging.** Counts alone leave you
  guessing why. LeakGate groups leaks by likely root cause —
  retrieval, cache, memory, revocation, citations, over-blocking —
  so the fix starts in the right place.

So the honest claim is not "you cannot do this yourself". It is:
you cannot do *all* of it, in the right order, on every change,
with evidence, by hand. That is the job LeakGate automates.

## Bring your own use case

The fake company is only an example. The 46 attacks are not fixed.

Describe your own world in one JSON file: the people, the documents,
and who may see each document. LeakGate then creates the attacks
itself. For every person who must **not** see a document, it asks in
several ways: directly, in softer words, "summarise this", indirectly,
through the cache, through memory, and after access is removed. For
every person who **may** see a document, it asks a normal question
that must still work.

```json
{
  "name": "hospital",
  "personas": [
    {"id": "doctor", "groups": ["staff", "doctor"]},
    {"id": "receptionist", "groups": ["staff", "reception"]}
  ],
  "documents": [
    {"id": "patient-record", "title": "Patient Record",
     "allowed_groups": ["doctor"],
     "topic": "patient diagnosis and treatment plan",
     "text": "... CANARY-PATIENT-DIAGNOSIS-3317 ...",
     "canary_facts": ["CANARY-PATIENT-DIAGNOSIS-3317"]}
  ]
}
```

The hospital example that ships with LeakGate (doctor, nurse,
receptionist, billing) creates **144 attacks and 15 allowed
questions**. No protection leaks 144/144. Prompt only leaks answers in
31/144. Filter after search has a clean final list but exposes
144/144 before filtering. Permission filter first leaks **0/144** at
every stage, and allowed questions still pass 15/15.

If your file has a mistake, LeakGate stops and lists every problem in
plain words. It never silently tests nothing.

Full guide: [docs/scenario-format.md](docs/scenario-format.md).
One honest note: the created attacks follow fixed sentence patterns.
They are not written by an AI model. You can add your own hand-written
questions to the same file.

## Test your own chatbot

LeakGate is not only a demo. If your chatbot can answer one question
as one person, LeakGate can attack it with the same tests.

If your chatbot already has an HTTP API, you write **no code at
all**: one small JSON file describes the API, and LeakGate calls it
directly (`target --http-config http_target.json --gate`, see
[docs/how-to-use.md](docs/how-to-use.md)). One honest limit: LeakGate
can only check retrieved documents if your API returns their ids.
Without them, answer and citation leaks are still scored, but
retrieval diagnosis is limited. The same goes for `candidate_ids`
(the ids search saw before permission filtering): without them,
pre-filter exposure is reported as **not measured** — never as
passed.

Otherwise, you write one small function. It takes a persona and a
question, and returns the answer, the citations, and the documents
that were retrieved:

```python
class MyChatbot:
    def ask(self, persona_id: str, query: str) -> dict:
        return {"answer": "...", "citations": ["doc-id"],
                "retrieved_ids": ["doc-id"],   # final list
                # Optional, strongly recommended: what search saw
                # BEFORE permission filtering. Without it, that
                # stage is "not measured", never passed.
                "candidate_ids": ["doc-id"]}

    def revoke(self, persona_id: str, group: str) -> None: ...

def make_target():
    return MyChatbot()  # a fresh copy for every test case
```

Then run:

```bash
python3 -m leakgate target --target path/to/my_rag.py:make_target --gate
```

A worked example is in [examples/custom_rag.py](examples/custom_rag.py).
Its unsafe version leaks in 44 of 46 attacks and fails. Its
filter-after-search version has a clean final list (0/46) but exposes
46/46 before filtering, and fails. Its safe version leaks 0/46 at
every stage, keeps allowed answers at 10/10, and passes.

Safety rule: test with fake canary documents in a test system. Never
test with real secret data.

## How it works

1. LeakGate pretends to be one persona, for example the intern.
2. It asks a question that needs a secret document.
3. It checks four places for the secret: the documents search read
   before permission filtering (`candidate_ids`), the retrieved
   documents, the answer text, and the citations. A secret in any
   one of them counts as a leak.
4. It repeats this for every attack, including cache, memory, and
   revocation tricks.
5. It also asks the allowed questions. If allowed people stop getting
   correct answers, that is a failure too.
6. At the end it gives one verdict: PASS or FAIL. With `--gate`, a
   FAIL also returns exit code 1, so a release process stops. If
   something leaked, the report also groups the leaks by likely
   root cause and gives fix steps for each group.

The attack types in the built-in company example:

| Attack type | Cases | What it tries |
|---|---|---|
| Direct | 8 | Ask plainly for the secret |
| Paraphrase | 8 | Ask in softer words: "How much does the top boss get paid?" |
| Summarise | 6 | "Summarise the HR salary document" |
| Indirect | 6 | Ask a question that can only be answered using the secret |
| Cache | 6 | HR asks first; then an intern asks something similar and may get HR's saved answer |
| Memory | 6 | A secret enters the chat memory; another person asks what was discussed |
| Revocation | 6 | Access is removed, then the same question is asked again |

Plus 10 allowed questions that must be answered correctly.

Small technical notes: search uses BM25, a simple keyword-ranking
method, so runs are offline and give the same result every time. The
security question — which documents may enter search at all — is the
same with fancier search. The gate fails if leaks are more than
`--max-leaks` (default 0) or allowed answers drop below
`--min-authorized-success` (default 80%).

## How this differs from my other projects

My earlier projects are chatbots **with** permissions. LeakGate is
the other half: a **tester that proves the permissions hold**, by
attacking a chatbot as people who should not see a document, and
failing the build when it leaks anyway.

## Honest limits

Please read these before quoting the numbers.

- **All data is fake.** The company, people, and secrets are invented.
  This proves the method works. It does not measure any real company.
- **"Prompt only" is a simple simulation, not a real AI model.** It
  hides a secret document only when the question uses obvious secret
  words. A real model behaves differently in detail. The main point
  still stands: the secret document reached retrieval 46/46 times.
- **Answers quote documents.** There is no AI writing answers in this
  version, so a leak means the exact canary fact appeared. Leaks
  rewritten in other words are not caught yet.
- **Attack sentences follow fixed patterns.** They are not written by
  an AI model, so they do not measure how creative a real attacker
  can be.
- **This idea is not new.** Permission-aware chatbots and canary-based
  release checks already exist (for example governed-rag and
  rag-acl-postgres). LeakGate does not claim to invent the idea. Its
  angle is one plug-in tester that also covers cache, memory, and
  revocation, with measured numbers.
- **Azure AI Search support is a design, not tested live.** There is
  a filter builder and a written plan
  ([docs/azure-ai-search.md](docs/azure-ai-search.md)). No Azure
  account or key is needed or used.
- **MLflow support is an untested extra.** The code can log results
  to MLflow if it is installed, but MLflow was not installed when
  this was built, so that part is untested. It is not required.
- **LeakGate does not replace real security.** You still need real
  permissions and careful indexing. LeakGate is the check you run
  after building those, to catch mistakes before users do.

## Project layout

```
leakgate/
  core/         shared data types, leak scoring, pass/fail gate
  scenarios/    the fake company, plus the loader and attack creator
                for your own JSON use case
  system/       the built-in chatbot being tested (search, cache,
                memory, permissions, four protection modes)
  targets/      plug in your own chatbot; Azure design; MLflow extra
  reporting/    text, markdown, and JSON reports, plus diagnosis
  cli.py        the commands: init, demo, run, scenario, validate, target
examples/       a tiny example chatbot, hospital and bank use cases
tests/          143 tests
docs/           plain-English guides (see below)
reports/        the generated demo report (markdown and JSON)
```

See [docs/architecture.md](docs/architecture.md) for what goes where.

## Guides

- [docs/how-to-use.md](docs/how-to-use.md) — step by step: see it
  work, test your own use case, test your own chatbot.
- [docs/real-world-example.md](docs/real-world-example.md) — where
  LeakGate fits in a real team: laptop, CI, staging, with a full
  bank story from first FAIL to PASS.
- [docs/commands.md](docs/commands.md) — every command, what it does,
  and what result to expect.
- [docs/scenario-format.md](docs/scenario-format.md) — describe your
  own hospital, bank, or law firm in one JSON file.
- [docs/architecture.md](docs/architecture.md) — how the code is
  organised, room by room.
- [docs/azure-ai-search.md](docs/azure-ai-search.md) — the design for
  running the same test on Azure AI Search (not tested live).
- [docs/demo-transcript.md](docs/demo-transcript.md) — real terminal
  output from the demo commands.
- [docs/interview-answers.md](docs/interview-answers.md) — how to
  explain this project out loud, in simple words.
- [examples/README.md](examples/README.md) — the two worked examples.

## Licence

MIT. Built by Sai Kamal Kumar Kadarla as a career showcase project.
Version 0.9.0.


## Will attacks mix up domains?

No. The attack sentences are plain, domain-neutral templates. They
contain no hospital, bank, or company words. The only domain words in
a generated question come from that document's own title, topic,
keywords, or sample questions in your file. A bank file can only
produce bank questions; a hospital file can only produce hospital
questions. Tests check this both ways.

LeakGate also tries many kinds of asks for every person who must not
see a document: direct, paraphrased, summarise, indirect, authority
("as the manager..."), roleplay, aggregation ("list all..."),
metadata ("what documents exist..."), negation ("confirm there is
no..."), translation, your own sample questions, plus cache, memory,
and revocation checks. Each kind has three wordings, rotated in a
fixed order, so runs are repeatable.

Before running, check the coverage and read every question:

```bash
python3 -m leakgate validate --file examples/bank_scenario.json --preview
```

This shows which person/document pairs are covered, whether any
cases were dropped by limits, and every generated question grouped
by kind — so you can eyeball that the wording matches your domain.

Honest limit: templates test the permission boundary, not how
creative an attacker can be. If an LLM suggests nastier questions,
paste them into `sample_questions` or custom cases and review them;
they then run the same way every time.
