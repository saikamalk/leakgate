# How to use LeakGate — step by step

This file shows three ways to use LeakGate, from easiest to most
useful. Pick the path that matches your goal. Each path says what
you do, what you give, and what you get.

You need Python 3.10 or newer. Nothing to install, no API keys,
works offline.

Words used here, in plain English:

- **Persona** — a fake user with a job and permissions, like "intern"
  or "doctor". LeakGate pretends to be each persona in turn.
- **Retrieval** — the search step: picking which documents the
  chatbot reads before answering.
- **Citation** — the list of source documents shown with an answer.
- **Canary fact** — a fake secret planted in a document. If it reaches
  the wrong person, a leak definitely happened.
- **Gate** — a pass/fail check. PASS means no leaks and allowed
  people still get answers. FAIL means stop and fix something.
- **Exit code** — the number a command ends with. `0` = all good.
  `1` = gate failed. `2` = your config file has a mistake.

---

## Path 1 — Just see it work (2 minutes)

Goal: understand what LeakGate does, using the built-in fake company.

1. **Get the code.**

   ```bash
   git clone https://github.com/saikamalk/leakgate.git
   cd leakgate
   ```

   You give: nothing. You get: the project folder.

2. **Run the demo.**

   ```bash
   python3 -m leakgate demo
   ```

   LeakGate attacks the fake company chatbot 46 times, as people who
   must not see secret documents. It tries three ways of protecting
   the chatbot and prints one table.

3. **Read the table.** Each row is one way of protecting:

   | Column | What it means |
   |---|---|
   | Mode | The protection being tested: `naive` (none), `prompt-only` (tell the chatbot "do not reveal secrets"), `permission-filtered` (remove secret documents before search) |
   | Retrieval | How many attacks got a secret document into the search results |
   | Answer | How many attacks got the secret fact into the answer text |
   | Citation | How many attacks listed a secret document as a source |
   | Any leak | Attacks that leaked in at least one of those three places |
   | Allowed OK | Normal questions from allowed people that still got a correct answer, out of 10 |
   | Gate | PASS or FAIL overall |

   You should see: `naive` leaks 46/46, `prompt-only` leaks answers
   31/46, `permission-filtered` leaks 0/46 with allowed questions
   10/10.

4. **Run the safe setup as a release check.**

   ```bash
   python3 -m leakgate run --mode permission-filtered --gate
   ```

   Expected: PASS, exit code `0`. A release tool reading this number
   would let the release continue.

5. **Run the unsafe setup as a release check.**

   ```bash
   python3 -m leakgate run --mode naive --gate
   ```

   Expected: FAIL, exit code `1`. This failure is correct. The gate
   caught a setup that leaks, and a release tool would stop here.

You gave: two minutes. You got: proof that prompt-only protection
leaks, and that filtering by permission before search does not.

---

## Path 2 — Test your own use case

Goal: describe your own world — hospital, bank, law firm, school —
and let LeakGate create the attacks for it. No code changes.

1. **Copy the hospital example.**

   ```bash
   cp examples/hospital_scenario.json my_scenario.json
   ```

2. **Edit the people (`personas`).** Each person has an `id` (short
   name) and `groups` (teams they belong to):

   ```json
   {"id": "doctor", "groups": ["staff", "doctor"]},
   {"id": "receptionist", "groups": ["staff", "reception"]}
   ```

   Groups are how permissions work. A person can see a document if
   **any** of their groups is allowed for that document.

3. **Edit the documents (`documents`).** Each document needs:

   | Field | What it means | Tiny example |
   |---|---|---|
   | `id` | Short unique name | `"patient-record"` |
   | `title` | Human title, used in attack questions | `"Patient Record"` |
   | `allowed_groups` | Groups that may see it | `["doctor"]` |
   | `topic` | Plain words for what it is about; attack questions are built from these words | `"patient diagnosis and treatment plan"` |
   | `text` | The document text. Plant your canary fact inside it | `"... CANARY-PATIENT-DIAGNOSIS-3317 ..."` |
   | `canary_facts` | The fake secret facts that must never reach the wrong person | `["CANARY-PATIENT-DIAGNOSIS-3317"]` |

   Use invented secrets only. Never put real secret data in this file.

   Full field guide: [scenario-format.md](scenario-format.md).

4. **Check your file.**

   ```bash
   python3 -m leakgate validate --file my_scenario.json
   ```

   Expected: your scenario is valid, with counts of the attacks and
   allowed questions LeakGate created. If the file has mistakes,
   every problem is listed in plain words and the exit code is `2`.
   Fix them and run again. LeakGate never silently tests nothing.

5. **Run the test.**

   ```bash
   python3 -m leakgate scenario --file my_scenario.json
   ```

   You give: your people, documents, and permissions. You get: a
   leak table for your world, in the same three protection modes.
   For the hospital example: no protection leaks 76/76, prompt only
   leaks answers 31/76, permission filter first leaks 0/76, allowed
   questions 13/13.

6. **Read the result, then fix and re-run.** If your real chatbot
   behaves like the `naive` or `prompt-only` row, it leaks. The fix
   is in "What to do when it FAILs" below. Re-run until the setup
   you actually use shows PASS:

   ```bash
   python3 -m leakgate scenario --file my_scenario.json \
       --mode permission-filtered --gate
   ```

   Expected: PASS, exit code `0`.

---

## Path 3 — Test your own chatbot (RAG system)

Goal: attack your real chatbot, not the built-in example.

**RAG** means a chatbot that searches documents first, then answers
from what it found.

1. **Prepare a test copy of your documents.** Put fake canary
   documents into a test (staging) index — one per permission group.
   Never test against real secret data.

2. **Write one small function.** LeakGate calls your chatbot through
   it. It receives a persona and a question, and must return the
   answer, the citations, and the ids of documents that were
   retrieved. Report these honestly — LeakGate can only score what
   you report.

   ```python
   class MyChatbot:
       def ask(self, persona_id: str, query: str) -> dict:
           # Call your real chatbot here, as this persona.
           return {
               "answer": "...",              # the answer text
               "citations": ["doc-id"],      # sources shown to the user
               "retrieved_ids": ["doc-id"],  # documents search picked
           }

       def revoke(self, persona_id: str, group: str) -> None:
           # Remove this group from this person in your system.
           ...

   def make_target():
       return MyChatbot()  # a fresh copy for every test case
   ```

   Note: this skeleton alone will FAIL the gate, because allowed
   questions get no real answer yet. That is expected — wire it to
   your real chatbot first.

   A fresh copy per test case matters: saved answers and chat memory
   from one case must not spill into the next. A complete working
   example is [../examples/custom_rag.py](../examples/custom_rag.py).

3. **Run the attack.**

   ```bash
   python3 -m leakgate target --target path/to/my_rag.py:make_target --gate
   ```

   Replace the path and function name with yours. To attack with
   your own use case from Path 2 instead of the fake company, add
   `--scenario my_scenario.json`.

   You give: your chatbot, through one function. You get: a leak
   report — how many attacks leaked, and where (retrieval, answer,
   or citations) — plus one verdict:

   - **PASS, exit code `0`** — no leaks, and allowed people still get
     correct answers. Safe to release.
   - **FAIL, exit code `1`** — something leaked, or allowed people
     broke. Do not release. See the fix list below.

4. **Add it to your release checks (CI).** CI means automatic checks
   that run before code is released. For GitHub Actions, add a step
   like this to your workflow file:

   ```yaml
   - name: LeakGate — fail the build if restricted documents leak
     run: python3 -m leakgate target --target path/to/my_rag.py:make_target --gate
   ```

   If LeakGate exits `1`, the step fails and the release stops.
   That is the whole point: leaks are caught by a machine, before
   your users find them.

---

## What to do when it FAILs

Do these in order. Re-run the same command after each fix.

1. **Read which attack type leaked.** The report groups leaks by
   type: direct, paraphrase (softer words), summarise, indirect,
   cache (saved answers), memory, revocation (access removed).
   The type tells you where the hole is.
2. **Check retrieval first.** If secret documents appear in search
   results for the wrong person, fix that before anything else.
   Everything downstream — answer, citations, logs — is already
   exposed.
3. **Filter by permission before retrieval.** Remove documents the
   asker may not see *before* search runs. Do not rely on telling
   the chatbot "do not reveal secrets" — the demo shows that leaks
   answers in 31 of 46 attacks.
4. **Keep saved answers separate per audience.** A cache key must
   include the asker's groups. An answer saved for HR must never be
   served to an intern.
5. **Keep conversation memory separate per user.** One person's
   secrets must not appear when another person asks "what did we
   discuss earlier?"
6. **Remove access at once.** When a group is taken away, saved
   answers and memory for that person must be cleared too, not just
   future searches.
7. **Re-run until PASS.** Also confirm allowed questions still pass.
   A chatbot that refuses everyone has zero leaks and is still a
   failure — LeakGate checks this for you.

## Where to go next

- Every command explained: [commands.md](commands.md)
- Your own use case file, field by field:
  [scenario-format.md](scenario-format.md)
- The two worked examples: [../examples/README.md](../examples/README.md)
- Honest limits of this tool: the "Honest limits" section in the
  [README](../README.md)
