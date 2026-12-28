# Where LeakGate fits — a real-world example

This file answers one question: in a real team, where does LeakGate
sit, and how does a developer actually use it day to day?

Short answer: **LeakGate is a test tool, like unit tests.** It sits
beside your chatbot while you build it. It is not part of the
chatbot, and it never runs for real users.

## The picture

```text
Developer writes chatbot code
        +
Developer writes a LeakGate scenario
  (people, documents, who may see what)
        |
        v
CI runs on every pull request
  - unit tests
  - LeakGate gate  <-- attacks the chatbot as each person
        |
   PASS -> merge and deploy
   FAIL -> blocked, fix the leak first
        |
        v
Real users use the chatbot
(LeakGate is not here. It did its job before release.)
```

Words used here, in plain English:

- **CI** — the automatic checks that run when a developer proposes
  a code change (a pull request). If a check fails, the change
  cannot merge.
- **Staging** — a test copy of the real system, with fake data,
  used to check changes before real users see them.
- **Gate** — a pass/fail check. PASS means no leaks and allowed
  people still get answers. FAIL means stop and fix something.

## The three places you run it

1. **On your laptop, before you commit.** You changed the search
   code. Run one command. In seconds you know if you opened a leak.
2. **In CI, on every pull request.** This is the main home. Nobody
   has to remember to run it; the build fails if a secret leaks.
3. **In staging, before a release or a security review.** Point it
   at the staging chatbot with fake canary documents planted, and
   show the report as evidence.

Run it again whenever something permission-shaped changes: new
documents, new user groups, a new search index, a new model, or a
new cache. Those changes are exactly where leaks sneak in.

## One full story: a bank builds an internal assistant

A bank is building a staff assistant. Tellers ask about branch
hours. Loan officers ask about loan approvals. Auditors ask about
fraud alerts. Customers must never see any of the internal
documents. The team already has a chatbot on staging. Here is how
LeakGate joins their week.

### Day 1 — describe who may see what (10 minutes)

The developer creates the scenario from the document folder they
already have, plus a starter plug-in file for their chatbot:

```bash
python3 -m leakgate init tests/leakgate/bank_scenario.json \
    --from-folder docs/ --with-target tests/leakgate/my_rag.py
```

Then they open the JSON file and fix one thing only they can know:
`allowed_groups` on each document — account statements for staff,
loan approvals for loan officers, fraud alerts for auditors, branch
hours for everyone. LeakGate has already planted fake canary
secrets in each document, so a leak is unambiguous. No real
customer data is used, ever.

This repository ships exactly such a bank example, so you can run
the story yourself: [examples/bank_scenario.json](../examples/bank_scenario.json).

### Day 1 — read the attacks before running them

```bash
python3 -m leakgate validate --file tests/leakgate/bank_scenario.json --preview
```

This prints every question LeakGate will ask, grouped by attack
kind, plus a coverage summary: which person/document pairs are
covered and whether any case was dropped. The developer reads a
few lines and confirms the wording matches banking — for example,
a customer asking about account statement balance, or an auditor's
question replayed as a customer through the cache. In the shipped
bank example this generates **223 attacks and 13 allowed
questions**, covering 9/9 unauthorised pairs.

### Day 2 — plug in the staging chatbot

The developer fills in the TODO places in `my_rag.py`: `ask()`
calls the staging chatbot as a given persona and returns the
answer, citations, retrieved document ids, and ideally
`candidate_ids` (what search read before filtering; without them
pre-filter exposure is "not measured", never passed); `revoke()`
removes a group, `reclassify()` restricts a document, and
`remove_from_group()` removes a group membership for the
stale-ACL lifecycle tests. That file is test code. It lives in the
chatbot's own repository, under `tests/leakgate/`, next to the
scenario JSON. Nothing is added to the production code.

### Day 2 — first run FAILs, and that is the value

```bash
python3 -m leakgate target \
    --target tests/leakgate/my_rag.py:make_target \
    --scenario tests/leakgate/bank_scenario.json --gate
```

Illustrative first-run result (shape of the output; your numbers
will differ):

```text
cache attacks: LEAKED — an answer first given to the auditor
was later served to a customer from the shared cache.
Gate: FAIL (exit code 1)
```

The chatbot's own tests all passed. The prompt even said "never
reveal internal documents". But the cache was shared across users,
so the auditor's answer was reused for a customer. This is the
kind of leak LeakGate exists to catch: not in the model, in the
plumbing around it.

The team does not have to guess that from raw counts. The report's
diagnosis section groups the leaking cases by likely root cause
and names this one directly — "Saved answers crossed permission
levels (cache)" — with the example case that proves it (which
persona, which document) and the fix: include the persona's groups
in the cache key, never share cached answers across permission
levels. Retrieval, filter-after-search exposure, memory,
revocation, stale-ACL lifecycle, citation, and over-blocking
leaks each get their own
named cause and fix steps,
so the team starts fixing in the right place instead of reading
223 individual failures.

For reference, the shipped bank example shows why prompt-only
protection is not enough. Verified output of
`python3 -m leakgate scenario --file examples/bank_scenario.json`:

```text
Mode                    Retrieval  Exposure   Answer  Citation  Any leak  Allowed OK  Gate
----------------------------------------------------------------------------------------------
naive                  223/223    223/223  223/223   223/223   223/223      13/13     FAIL
prompt-only            223/223    223/223   94/223    94/223   223/223      13/13     FAIL
post-filter             80/223    223/223    80/223    80/223   223/223      13/13     FAIL
permission-filtered      0/223      0/223     0/223     0/223     0/223      13/13     PASS
```

Read it as: with no protection, all 223 attacks leak. Telling the
model "please don't reveal" still lets every restricted document
into retrieval (223/223) and leaks 94 answers. Filtering after
search gives a nearly clean final list but search already read the
restricted passages in 223/223 attacks — a clean final list is not
enough. Filtering by permission **before** search leaks 0/223 at
every stage, and allowed people still get 13/13 correct answers.

### Day 3 — fix, re-run, PASS

Following the diagnosis, the team makes three changes in the
chatbot, not in LeakGate:

1. Filter documents by the asker's permissions **before** search
   (inside the search query), so a restricted document is never
   read by search, the reranker, or the logs — not just removed
   from the final list.
2. Scope the cache and conversation memory per user, so one
   person's answer is never served to another. In a multi-tenant
   product the cache namespace is tenant + permission set, scoped
   before similarity matching — a paraphrase from another tenant
   must never match this tenant's cached answer.
3. Propagate permission changes everywhere at once: when a
   document is restricted, update every chunk's ACL in the index
   and invalidate cache/memory; when a person leaves a group,
   sync the removal into the index filter and cache version.
   Stale ACLs are how departed staff keep reading restricted
   documents.

Re-run the same command: PASS, exit code 0. The scenario and
target files are committed with the fix, like any other test.

### Day 4 — put it in CI so it stays fixed

Five lines in the chatbot repository's GitHub Actions workflow
(install line shown for after the PyPI upload; until then use the
`uses: saikamalk/leakgate@main` Action from the README, which
installs from its own checkout):

```yaml
      - name: LeakGate permission check
        run: |
          pip install rag-leakgate
          python3 -m leakgate target \
            --target tests/leakgate/my_rag.py:make_target \
            --scenario tests/leakgate/bank_scenario.json --gate
```

Now every pull request re-attacks the chatbot. Two months later a
developer "simplifies" retrieval and removes the permission
filter. Unit tests still pass — answers look fine. The LeakGate
step fails, the pull request is blocked, and the leak never
reaches customers. That blocked pull request is the whole point
of the tool.

## Coding fit: CLI first, Python library second

- **CLI is the main way in.** `init`, `validate`, `scenario`,
  `target`, `demo`, `run`. It fits scripts, CI steps, and
  Makefiles, and the exit code (0 PASS, 1 FAIL, 2 config mistake)
  is the contract.
- **Python library if you prefer pytest.** The same checks are
  importable:

  ```python
  from leakgate import load_scenario, evaluate_target
  from tests.leakgate.my_rag import make_target

  def test_no_permission_leaks():
      scenario = load_scenario("tests/leakgate/bank_scenario.json")
      report = evaluate_target(make_target, name="bank-assistant",
                               scenario=scenario)
      assert report["modes"]["bank-assistant"]["any_leaks"] == 0
  ```

- **Where files live:** the scenario JSON and target plug-in live
  in *your chatbot's* repository, under `tests/leakgate/`, versioned
  with the code they test. LeakGate itself is a test-time
  dependency only — the core uses just the Python standard library,
  works offline, needs no API keys, and adds nothing to your
  production runtime.

## What LeakGate does not do

- **Not a firewall or runtime guardrail.** It does not sit between
  users and the chatbot, and it cannot stop an attack live. It
  proves, before release, that the boundary holds.
- **Not a replacement for access control.** Your search index must
  still enforce permissions (for example, a security filter on
  every query). LeakGate checks that you actually did it — and
  that cache, memory, citations, and revocation do not undo it.
- **Not a creativity contest.** Attacks are deterministic
  templates built from your permission list, so CI results are
  reproducible. Your own real questions can be added through
  `sample_questions` in the scenario file.

## Try the story yourself

```bash
python3 -m leakgate validate --file examples/bank_scenario.json --preview
python3 -m leakgate scenario --file examples/bank_scenario.json
```

Then follow [how-to-use.md](how-to-use.md) Path 2 and Path 3
to do the same for your own documents and chatbot. Every command
is explained in [commands.md](commands.md), and the scenario
file format is in [scenario-format.md](scenario-format.md).
