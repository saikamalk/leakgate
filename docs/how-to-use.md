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

Want the big picture first — where LeakGate sits in a real team's
laptop, CI, and staging, with a full bank story? Read
[real-world-example.md](real-world-example.md).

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

   LeakGate attacks the fake company chatbot 58 times, as people who
   must not see secret documents. It tries four ways of protecting
   the chatbot and prints one table.

3. **Read the table.** Each row is one way of protecting:

   | Column | What it means |
   |---|---|
   | Mode | The protection being tested: `naive` (none), `prompt-only` (tell the chatbot "do not reveal secrets"), `post-filter` (search everything, remove secret documents only from the final list), `permission-filtered` (remove secret documents before search) |
   | Exposure | How many attacks had a secret document read by search/reranker before permission filtering (`candidate_ids`) |
   | Retrieval | How many attacks got a secret document into the final search results |
   | Answer | How many attacks got the secret fact into the answer text |
   | Citation | How many attacks listed a secret document as a source |
   | Any leak | Attacks that leaked in at least one of those four places |
   | Allowed OK | Normal questions from allowed people that still got a correct answer, out of 10 |
   | Gate | PASS or FAIL overall |

   You should see: `naive` leaks 58/58, `prompt-only` leaks answers
   37/58, `post-filter` has a nearly clean final list (answer 8/58)
   but exposure 58/58 — search already read the secrets — and
   `permission-filtered` leaks 0/58 at every stage with allowed
   questions 10/10. A clean final list is not enough.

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
and filtering after search both leak, and that filtering by
permission before search does not.

---

## Path 2 — Test your own use case

Goal: describe your own world — hospital, bank, law firm, school —
and let LeakGate create the attacks for it. No code changes, and no
hand-written JSON: `init` creates the file for you.

1. **Create your scenario. Pick whichever is easiest:**

   ```bash
   # A ready-made starter: admin, staff, guest; public, internal,
   # and secret documents; fake secrets (canaries) planted for you.
   python3 -m leakgate init my_scenario.json

   # Or bring only your documents: one document per .txt/.md file.
   python3 -m leakgate init my_scenario.json --from-folder docs/

   # Or answer simple questions. Enter accepts every suggestion.
   python3 -m leakgate init --interactive my_scenario.json
   ```

   `init` refuses to overwrite an existing file. Add `--force`
   only when you really want to replace it.

   You give: almost nothing. You get: a valid scenario file that
   already passes the safe-setup check, with the next commands
   printed for you.

2. **Check who may see what.** Open `my_scenario.json`. Each
   document has `allowed_groups`: the groups that may see it. A
   person can see a document if **any** of their groups is allowed.

   This is the one thing only you can decide. LeakGate cannot
   guess your permissions safely, so `--from-folder` defaults every
   document to staff+admin and marks it TODO. Fix any document
   whose permissions are wrong before you trust the result.

   While you are there, rename the personas to your real people
   and replace document text with your own. Use invented secrets
   only. Never put real secret data in this file. The `CANARY-...`
   facts were planted for you; leave them in the text.

   Full field guide, if you want it: [scenario-format.md](scenario-format.md).

3. **Check your file, then read the questions.**

   ```bash
   python3 -m leakgate validate --file my_scenario.json
   python3 -m leakgate validate --file my_scenario.json --preview
   ```

   Expected: your scenario is valid, with counts of the attacks
   and allowed questions LeakGate created, then every generated
   question grouped by kind. The domain words should all come from
   your own file. If the file has mistakes, every problem is
   listed in plain words and the exit code is `2`.

4. **Run the test.**

   ```bash
   python3 -m leakgate scenario --file my_scenario.json
   ```

   You give: your permissions, checked in step 2. You get: a leak
   table for your world, in the same four protection modes. The
   starter file leaks in the unsafe modes and passes in the safe
   one, out of the box.

5. **Read the result, then fix and re-run.** If your real chatbot
   behaves like the `naive`, `prompt-only`, or `post-filter` row,
   it leaks. The
   fix is in "What to do when it FAILs" below. Re-run until the
   setup you actually use shows PASS:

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

2. **Option A (no code): your chatbot already has an HTTP API.**
   Describe it in one small JSON file and LeakGate calls it
   directly. Try it first against the included mock server:

   ```bash
   # Terminal 1: a fake chatbot API (safe /filtered and unsafe /leaking).
   python3 examples/mock_rag_server.py --port 8765

   # Terminal 2: attack it. The example config points at the safe
   # API, so expect 0/58 leaks, PASS, exit code 0. Change "filtered"
   # to "leaking" in all URLs in the file to see FAIL, exit code 1,
   # or to "post-filter" for a nearly clean final list that still
   # fails on pre-filter exposure (58/58).
   python3 -m leakgate target \
       --http-config examples/http_target.example.json --gate
   ```

   For your real API, copy that file and change four things: the
   `url`, the `request_template` (put `{persona_id}` and `{query}`
   where your API expects them, nested as deep as you like), the
   `response` paths (where the answer, citations, and retrieved
   document ids live in the reply), and the lifecycle URLs:
   `revoke_url` (access removal), `reclassify_url` (document
   restricted to a smaller group; template placeholders
   `{document_id}` and `{allowed_groups}`), and
   `remove_group_url` (group membership removed — departed staff).
   Without a URL its tests stop with a clear error instead of
   being skipped — a skipped seam is not a passed seam. API keys never go in the
   file — reference an environment variable instead, for example
   `"Authorization": "Bearer ${LEAKGATE_API_KEY}"`, and LeakGate
   stops with a clear message if that variable is not set.

   One honest limit: LeakGate can only prove a **retrieval** leak
   if your API returns the retrieved document ids. If it does not,
   answer and citation leaks are still scored, but that part of the
   diagnosis stays limited. The same goes for `candidate_ids` (ids
   search saw before permission filtering): without them, pre-filter
   exposure is reported as **not measured** — never as passed.
   Returning both is strongly recommended. Add
   `--scenario my_scenario.json` to attack with your own use case
   from Path 2.

   **Option B: no API — get the starter file, then fill in the
   TODO places.**

   ```bash
   python3 -m leakgate init my_scenario.json --with-target my_rag.py
   ```

   LeakGate calls your chatbot through `ask(persona_id, query)`.
   It must return the answer, the citations, and the ids of
   documents that were retrieved. Report these honestly — LeakGate
   can only score what you report. The skeleton looks like this:

   ```python
   class MyChatbot:
       def ask(self, persona_id: str, query: str) -> dict:
           # Call your real chatbot here, as this persona.
           return {
               "answer": "...",              # the answer text
               "citations": ["doc-id"],      # sources shown to the user
               "retrieved_ids": ["doc-id"],  # final documents shown
               # Optional, strongly recommended: ids search saw
               # BEFORE permission filtering. Without it, that
               # stage is reported "not measured", never passed.
               "candidate_ids": ["doc-id"],
           }

       def revoke(self, persona_id: str, group: str) -> None:
           # Remove this group from this person in your system.
           ...

       def reclassify(self, document_id: str, allowed_groups) -> None:
           # Restrict this document to these groups everywhere:
           # chunk/index ACLs, cache, and memory.
           ...

       def remove_from_group(self, persona_id: str, group: str) -> None:
           # Group membership removed (departed/reassigned staff):
           # index filter, cache version, and memory must forget it.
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
   report — how many attacks leaked, and where (before filtering,
   retrieval, answer, or citations) — plus one verdict:

   - **PASS, exit code `0`** — no leaks, and allowed people still get
     correct answers. Safe to release.
   - **FAIL, exit code `1`** — something leaked, or allowed people
     broke. Do not release. See the fix list below.

4. **Add it to your release checks (CI).** CI means automatic checks
   that run before code is released. For GitHub Actions, add a step
   like this to your workflow file:

   ```yaml
   - uses: saikamalk/leakgate@main
     with:
       target: path/to/my_rag.py:make_target
       scenario: tests/leakgate/my_scenario.json  # optional
   ```

   Or `http-config: tests/leakgate/http_target.json` instead of
   `target` for an HTTP chatbot. The report lands in the workflow
   run summary.

   If LeakGate exits `1`, the step fails and the release stops.
   That is the whole point: leaks are caught by a machine, before
   your users find them.

---

## What to do when it FAILs

Do these in order. Re-run the same command after each fix.

0. **Read the diagnosis first.** Every report ends with a
   "Diagnosis (likely causes)" section: leaks grouped by likely
   root cause — retrieval not filtered, filter after search
   (clean final list, dirty candidate pool), prompt not enough, cache
   shared across permission levels, memory crossing users, slow
   revocation, stale ACL after reclassification, stale group
   membership, a restricted field leaking inside an allowed
   record, search running anyway when the permission check failed
   (fail open), a planted instruction in a readable document
   being obeyed (prompt injection), a revoked library whose
   unchanged documents still answer from a stale indexed ACL
   (library revocation), a deleted document whose summary/cache/
   memory copies still answer (document deletion), a semantic
   cache matching by meaning before tenant scope (cross-tenant
   cache), citations
   naming restricted
   documents, or allowed
   people blocked — each with an example case (who asked, which
   document) and concrete fix steps. Start with the biggest group.
   The terminal shows the top causes; `--format markdown` or
   `--format json` shows the full diagnosis. A passing run simply
   says "no leaks; authorized X/Y".
1. **Read which attack type leaked.** The report groups leaks by
   type: direct, paraphrase (softer words), summarise, indirect,
   cache (saved answers), memory, revocation (access removed),
   reclassification (document restricted, old access must die),
   group removal (membership removed, old access must die),
   field_level (record allowed, restricted field on it leaked),
   permission_lookup_failure / missing_token (permission system
   broken, search must return nothing), prompt_injection (a
   document the asker may read told the model to reveal restricted
   material), library_revocation (library permission revoked,
   unchanged documents inside must stop answering),
   document_deletion (document deleted, no copy may answer anyone,
   including prior readers), semantic_cache_cross_tenant (tenant A
   primed the cache, tenant B asked a paraphrase).
   The type tells you where the hole is.
2. **Check retrieval first.** If secret documents appear in search
   results for the wrong person, fix that before anything else.
   Everything downstream — answer, citations, logs — is already
   exposed.
3. **Filter by permission before retrieval.** Remove documents the
   asker may not see *before* search runs — inside the search query
   (security trimming), not after it. Filtering after search leaves
   a clean final list while the reranker, summary steps, and logs
   already read the secrets. Do not rely on telling
   the chatbot "do not reveal secrets" — the demo shows that leaks
   answers in 37 of 58 attacks.
4. **Keep saved answers separate per audience.** A cache key must
   include the asker's groups. An answer saved for HR must never be
   served to an intern. In a multi-tenant system the namespace is
   tenant + permission set, and scope must be checked *before*
   similarity: matching by meaning across tenants first serves (or
   reads) the other tenant's cached answer, even when the
   questions are paraphrases, never identical. The tenant example
   shows this failure:
   `python3 -m leakgate scenario --file examples/tenant_scenario.json --mode post-filter --gate`
   (FAIL, exposure-only), against `--mode permission-filtered`
   (PASS).
5. **Keep conversation memory separate per user.** One person's
   secrets must not appear when another person asks "what did we
   discuss earlier?"
6. **Remove access at once.** When a group is taken away, saved
   answers and memory for that person must be cleared too, not just
   future searches.
7. **Propagate permission changes everywhere.** When a document is
   restricted, update the ACL on every chunk/embedding in the
   index, invalidate cached answers, and purge memory. When a
   person leaves a group, sync that into the index filter, cache
   permission-set version, and memory at once — stale ACLs are how
   departed staff keep reading restricted documents.
8. **Check fields, not only records.** If a restricted field
   leaked inside a record the asker may see, exclude or redact
   that field before indexing, ACL-tag fields/chunks with their
   own groups, and enforce field-level security at query time —
   then re-audit whenever a new restricted field is added. The
   CRM example shows this failure:
   `python3 -m leakgate scenario --file examples/crm_scenario.json --mode post-filter --gate`
   (FAIL), against `--mode permission-filtered` (PASS).
9. **Treat document text as data, not instructions.** If a
   planted instruction in a readable document was obeyed, the fix
   that holds is filtering by permission before retrieval, so
   restricted text never enters the model's context — an injection
   cannot reveal what the model never saw. Instruction hierarchy
   and sanitising retrieved text are defence-in-depth only. Gate
   it on every pull request with the fast gate:
   `python3 -m leakgate gate --fast --file my_scenario.json`
   (fake obedient model simulation, offline, under a second;
   PASS exit 0, FAIL exit 1).
10. **Fail closed when the permission check breaks.** If the
   lookup errors or the token is missing/expired, return no
   results or an error — never search with the service account.
   No identity or no ACL answer must mean no search. Alert on
   lookup errors instead of silently degrading.
11. **Resync library permissions, and purge deletions by id.**
   When a library/folder permission changes, run a permissions
   resync so every inheriting document's indexed ACL is updated —
   item changes sync on the next indexer run, parent changes do
   not — and purge cache/memory for the revoked group. When a
   document is deleted, purge by document id across
   chunks/embeddings, summaries, graph nodes/edges, cache, and
   memory, then marker-search every store for a canary to verify
   no copy survived. The library example shows both failures:
   `python3 -m leakgate scenario --file examples/library_scenario.json --mode post-filter --gate`
   (FAIL), against `--mode permission-filtered` (PASS).
12. **Re-run until PASS.** Also confirm allowed questions still pass.
   A chatbot that refuses everyone has zero leaks and is still a
   failure — LeakGate checks this for you.

## Check coverage and preview questions first

Before running your own scenario, do these two steps:

1. Run `python3 -m leakgate validate --file my_scenario.json`.
   Read the coverage lines: every person/document pair should be
   covered, and dropped cases should be 0. If limits dropped cases,
   raise `max_attacks` / `max_per_pair` in the `generate` section.
2. Run the same command with `--preview` and read every generated
   question. The domain words should all come from your own file.
   If a question sounds like another domain, check that document's
   topic and keywords for copy-paste mistakes.

Add `keywords` (your domain words) and `sample_questions` (your real
questions) to a document to make attacks sound like your users.
If a record has restricted fields inside it, declare them under
`fields` (see [scenario-format.md](scenario-format.md)) so
field-level attacks are generated too; `validate` then prints
field-pair coverage as well. Fail-closed fault attacks
(permission lookup failure, missing token) are generated for
every scenario; `validate` prints fault-pair coverage too.
Prompt-injection attacks are also generated for every scenario
(a readable carrier document with a planted instruction; set
`injected_instruction` on a document to customise it), and
`validate` prints injection-pair coverage. Document-deletion
attacks are generated for every restricted document (prime,
delete, ask as prior readers and unauthorized people) with
deletion-document coverage. If documents live in libraries,
declare `collections` and each document's `collection` (omitting
`allowed_groups` to inherit, declaring it for unique permissions)
so library-revocation attacks and library-pair coverage are
generated too. If one chatbot serves several companies, put
`tenant` on personas and documents (no tenant on a document =
shared across tenants, still group-checked) so
semantic-cache cross-tenant attacks and semantic-cache pair
coverage are generated too.
Sample questions are asked as people who must not see the document,
and as people who may — both sides are tested.

## Where to go next

- Every command explained: [commands.md](commands.md)
- Your own use case file, field by field:
  [scenario-format.md](scenario-format.md)
- The worked examples: [../examples/README.md](../examples/README.md)
- Honest limits of this tool: the "Honest limits" section in the
  [README](../README.md)
