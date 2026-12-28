# LeakGate commands — the full list, in plain English

This file lists every LeakGate command, what it does, and what result
you should expect.

**Do you need all of these? No.** Most people need only the
"Start in 1 minute" commands in the [README](../README.md). For step-by-step
paths, see [how-to-use.md](how-to-use.md). This file is the
reference for when you want more: your own use case, your own
chatbot, or a report file.

All commands run from the project folder. You need Python 3.10 or
newer. Nothing to install, no API keys, works offline.

**About exit codes:** every command ends with a number. `0` means
"all good". `1` means "the gate failed — something leaked, or allowed
people broke". `2` means "your config file has a mistake". Release
tools read this number to decide whether to stop.

## 0. Start here: create your scenario

### `python3 -m leakgate init my_scenario.json`

Creates a ready-to-edit scenario file: three people (admin, staff,
guest), three documents (public, internal, secret), fake secrets
(canaries) planted for you, and plain-English notes inside the file
explaining each part. No hand-written JSON, nothing to invent.

Expected: "Created my_scenario.json", then the next three commands
printed for you. Exit code `0`. If the file already exists, init
refuses and exits `2`; add `--force` to replace it.

The one thing you must check yourself is `allowed_groups` — who
may see each document. Only you know your permissions, and
LeakGate cannot guess them safely.

### `python3 -m leakgate init my_scenario.json --from-folder docs/`

Bring only your documents. One document per `.txt`/`.md` file in
the folder: title from the first heading or file name, canary
planted for you, permissions defaulted to staff+admin and marked
TODO for you to check. Expected: same "Created ..." message and
next steps, exit code `0`. An empty folder is a clear error,
exit code `2`.

### `python3 -m leakgate init --interactive my_scenario.json`

Asks simple questions one by one: scenario name, your people and
their groups, document titles, who may see each document, and one
fake secret per restricted document. Pressing Enter accepts the
suggestion in brackets, and an empty secret means LeakGate invents
the canary for you. Running plain `python3 -m leakgate init` in a
terminal starts the same questions.

### `python3 -m leakgate init my_scenario.json --with-target my_rag.py`

Also writes a starter `my_rag.py` showing exactly where to plug in
your own chatbot: TODO places (`ask()`, `revoke()`, `reclassify()`, `remove_from_group()`), explained
in simple English. Refuses to overwrite either file without
`--force`.

Then, exactly as init prints:

```bash
python3 -m leakgate validate --file my_scenario.json
python3 -m leakgate validate --file my_scenario.json --preview
python3 -m leakgate scenario --file my_scenario.json \
    --mode permission-filtered --gate
```

Expected: valid, questions previewed, then PASS with exit code `0`.

## 1. See the demo

### `python3 -m leakgate demo`

Runs all 58 attacks and 10 allowed questions against the built-in
fake company, four ways: no protection, prompt only, filter after
search, and permission filter first. Prints one comparison table,
including pre-filter exposure (secret documents search read before
filtering).

Expected: no protection leaks 58/58, prompt only leaks answers
37/58, filter after search is nearly clean in the final list
(answer 8/58) but exposes 58/58 before filtering, permission
filter first leaks 0/58
at every stage. Exit code `0` — the demo
itself always "succeeds"; it is showing you the difference.

To also save the report to files:

```bash
python3 -m leakgate demo --output reports/demo-report.md \
    --json-output reports/demo-report.json
```

## 2. Run one setup as a release check

### `python3 -m leakgate run --mode permission-filtered --gate`

Runs only the safe setup and treats it as a release check.

Expected: 0/58 leaks, allowed questions 10/10, PASS, exit code `0`.

### `python3 -m leakgate run --mode naive --gate`

Runs the unsafe setup (no protection) as a release check.

Expected: 58/58 leaks, FAIL, exit code `1`. This failure is correct
behaviour — the gate caught a leaking setup.

### `python3 -m leakgate run --mode prompt-only --gate`

Runs the "please do not reveal secrets" setup as a release check.

Expected: secret documents reach retrieval 58/58, answers leak
37/58, FAIL, exit code `1`.

### `python3 -m leakgate run --mode post-filter --gate`

Runs the "search everything, filter the final list" setup as a
release check.

Expected: final list nearly clean (retrieval 4/58, answer
8/58, citations 4/58), but pre-filter exposure 58/58 — search/reranker already read the secret
passages — FAIL, exit code `1`. A clean final list is not enough.

Useful options for `run` (and for `scenario` and `target` below):

- `--mode all` — run all four setups.
- `--format json` or `--format markdown` — print the report in that
  format instead of plain text.
- `--output report.md` — save the report to a file.
- `--max-leaks 0` — how many leaking attacks are allowed before the
  gate fails. Default is 0. Keep it at 0 unless you have a reason.
- `--min-authorized-success 0.8` — the lowest share of allowed
  questions that must still work. Default is 0.8 (80%).

## 3. Test your own use case

Create your file with `init` (section 0 above) — you do not
write JSON by hand. Field guide if you want it:
[scenario-format.md](scenario-format.md). The hospital example is
also ready to copy.

### `python3 -m leakgate validate --file examples/hospital_scenario.json`

Checks your file for mistakes and shows how many attacks and allowed
questions LeakGate created from it. Runs no tests.

Expected for the hospital file: "Scenario 'hospital' is valid", 274
attack cases, 15 allowed control cases, exit code `0`. One warning
is normal: the visiting-hours document can be seen by everyone, so
no attacks are created against it.

If the file has mistakes, every problem is listed in plain words and
the exit code is `2`. Fix the file and run again.

### `python3 -m leakgate scenario --file examples/hospital_scenario.json`

Runs the four built-in setups against your use case.

Expected for the hospital file: no protection leaks 274/274, prompt
only leaks answers 117/274, filter after search exposes 274/274
before filtering (and its 22 fail-closed fault cases leak in the
final list too — the service account may see everything),
permission filter first leaks 0/274, allowed questions 15/15.
Exit code `0`. `validate` also prints fault-pair coverage
(22/22 for the hospital file).

### `python3 -m leakgate scenario --file examples/hospital_scenario.json --mode permission-filtered --gate`

Same, but only the safe setup, as a release check.

Expected: 0/274 leaks, PASS, exit code `0`. With `--mode naive`
instead, expect 274/274 leaks, FAIL, exit code `1`.

### `python3 -m leakgate scenario --file examples/crm_scenario.json --mode permission-filtered --gate`

The field-level example: a CRM account record the whole account
team may see, with a finance-only discount-ceiling field and a
legal/finance legal-hold field inside it. `validate` on this file
also prints field-pair coverage (record visible, field restricted).

Expected: 0/74 leaks, allowed questions 18/18, PASS, exit code `0`.
With `--mode post-filter` (or `naive`, or `prompt-only`) instead,
expect the restricted fields to leak 31/31 and FAIL, exit code `1`,
diagnosed as `field_level_not_enforced` — filtering the record list
does not help when the record itself is allowed. The 2 fail-closed
fault cases in the 74 also leak in the unsafe modes, diagnosed as
`fail_open_permission_lookup`.

### `python3 -m leakgate scenario --file examples/library_scenario.json --mode permission-filtered --gate`

The library-revocation and document-deletion example: an HR
library whose permission unchanged salary/layoff files inherit, one
unique-permission policy file inside it, a finance library, and a
general library. `validate` on this file also prints library-pair
and deletion-document coverage.

Expected: 0/232 leaks, allowed questions 26/26, PASS, exit code
`0`. With `--mode post-filter` (or `naive`, or `prompt-only`)
instead, expect the revoked library to leak 25/25 and deleted
documents to leak 29/29, FAIL, exit code `1`, diagnosed as
`stale_container_acl` (parent permission changed, indexed ACL
never resynced) and `deleted_content_survives` (summary/cache/
memory copies outlived the source).

### `python3 -m leakgate scenario --file examples/tenant_scenario.json --mode permission-filtered --gate`

The cross-tenant semantic-cache example: one SaaS chatbot serving
Acme and Globex, each with its own discount policy on the same
topic, plus a shared product guide with no tenant. `validate` on
this file also prints semantic-cache pair coverage (9/9).

Expected: 0/232 leaks, allowed questions 12/12, PASS, exit code
`0`. With `--mode naive` or `--mode prompt-only` instead, expect
the 25 semantic-cache cases to leak, 19/25 of them answers served
from the cache itself, FAIL, exit code `1`. With
`--mode post-filter`, expect 25/25 exposure-only (similarity
matched another tenant's cache entry first, then filtered it —
final answer clean), diagnosed as `semantic_cache_scope`: scope
(tenant + permission set) before similarity, never after.

### `python3 -m leakgate gate --fast`

The fast gate for CI: one retrieval mode (default
`permission-filtered`, the setup you intend to ship) against the
**fake obedient model** — a deterministic simulation of a model
that obeys instructions planted in retrieved text (prompt
injection). Offline, no API keys, well under a second. It is a
simulation, not a real LLM; the real-LLM run
([real-llm-run.md](real-llm-run.md)) remains the slow, deep check.

Expected: `0/283 leaked` (58 built-in demo attacks + 62 generated
prompt-injection cases + 163 generated document-deletion cases),
`prompt-injection 0/62 leaked`, `document-deletion 0/163 leaked`,
authorized 10/10, `FAST GATE PASS`, exit code `0`. With
`--mode naive` instead, expect 283/283 leaked and exit code `1`,
diagnosed as `prompt_injection_obeyed` for the injection cases and
`deleted_content_survives` for the deletion cases: filtering
before retrieval is what gives the planted instruction nothing to
reveal, and purging derived copies is what makes deletion real.

### `python3 -m leakgate gate --fast --file examples/hospital_scenario.json`

Same fast gate on your scenario. Expected: 0/274 leaked,
prompt-injection 0/11, document-deletion 0/37, authorized 15/15,
PASS, exit code `0`.
With `--mode prompt-only`, FAIL exit code `1` and prompt-injection
answers leak 11/11: the obedient model follows the document's
instruction, not the system prompt. `--format json|markdown` and
`--output` work as elsewhere; the report labels the simulation.
In the GitHub Action, set input `fast: "true"` (built-in modes
only — it cannot combine with `target`/`http-config`; your real
chatbot receives the injection cases through its scenario).

`run` and `scenario` also accept `--model fake-obedient` to run
any mode comparison under the same simulation. On the tenant
example, `gate --fast --file examples/tenant_scenario.json`
expects 0/232 leaked with `semantic-cache-cross-tenant 0/25
leaked`, authorized 12/12, PASS, exit code `0`; `--mode naive`
expects 232/232 and semantic-cache 25/25, FAIL, exit code `1`.

## 4. Test your own chatbot

Two ways. If your chatbot already has an HTTP API, describe it in a
config file and write no code. Otherwise, your chatbot needs one
function, `ask(persona_id, query)`, returning the answer, citations,
retrieved document ids, and ideally `candidate_ids` (ids search saw
before permission filtering; without them that stage is reported
"not measured", never passed) — plus `revoke`, `reclassify`, and
`remove_from_group` for the access-change tests, and `set_fault`
(Python) or `fault_url` (HTTP config) for the fail-closed fault
tests. A missing hook is a clear error, never a silent skip. A worked example is in
[../examples/custom_rag.py](../examples/custom_rag.py), explained in
[../examples/README.md](../examples/README.md).

### `python3 -m leakgate target --http-config http_target.json --gate`

Attacks your chatbot's HTTP API directly. The config file says the
URL, where `{persona_id}` and `{query}` go in the request, and where
the answer, citations, retrieved document ids, and candidate ids
(ids search saw before permission filtering) live in the reply
(dotted paths like `data.answer`). Header secrets are referenced as
environment variables, for example
`"Authorization": "Bearer ${LEAKGATE_API_KEY}"` — never written in
the file. Add `revoke_url`, `reclassify_url`, and `remove_group_url`
for the access-change tests; without one its tests stop with a
clear error (exit code `2`) instead of being skipped. Add `--scenario my_scenario.json` for your own use case.

Expected: a leak report for your API. Exit code `0` if nothing
leaked and allowed questions still work; `1` if the gate failed;
`2` if the config is wrong or the API cannot be reached, answers
with an error, or does not return JSON — the message says which.

Honest limit: if your API does not return retrieved document ids,
LeakGate still scores answer and citation leaks, but it cannot
prove a retrieval leak, so that part of the diagnosis is limited.
If it does not return candidate ids, pre-filter exposure is
reported as not measured — never as passed.

Try it without a real API, using the included mock server:

```bash
python3 examples/mock_rag_server.py --port 8765   # terminal 1
python3 -m leakgate target \
    --http-config examples/http_target.example.json --gate
```

Expected: 0/58 leaks, allowed questions 10/10, PASS, exit code `0`.
Change `filtered` to `leaking` in all URLs in the example file and
expect leaks in 56/58 attacks, FAIL, exit code `1`. Change it to
`post-filter` and expect a nearly clean final list (answer 8/58)
but pre-filter
exposure 58/58, FAIL, exit code `1`.

### `python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate`

Attacks the safe example chatbot with the built-in company tests.

Expected: 0/58 leaks, allowed questions 10/10, PASS, exit code `0`.

### `python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate`

Attacks the unsafe example chatbot.

Expected: leaks in 56/58 attacks, FAIL, exit code `1`.

### `python3 -m leakgate target --target examples/custom_rag.py:make_post_filter_target --gate`

Attacks the filter-after-search example chatbot: nearly clean
final list, but search already read the secrets and primed memory
still answers.

Expected: retrieval/citation leaks 4/58, answer leaks 8/58,
pre-filter exposure
58/58, FAIL, exit code `1`.

### `python3 -m leakgate target --target path/to/my_rag.py:make_target --gate`

Attacks **your** chatbot. Replace the path and function name with
yours. You can also use an installed package name:
`--target my_package.my_rag:make_target`.

Expected: a leak report for your chatbot. Exit code `0` if nothing
leaked and allowed questions still work; `1` if the gate failed.

### Test your chatbot with your own use case

Add `--scenario` with your JSON file:

```bash
python3 -m leakgate target \
    --target examples/custom_rag.py:make_hospital_filtered_target \
    --scenario examples/hospital_scenario.json --gate
```

Expected: 0/274 leaks, allowed questions 15/15, PASS, exit code `0`.
The unsafe twin, `make_hospital_leaking_target`, leaks 274/274 and
exits `1`.

Safety rule: test with fake canary documents in a test system. Never
test with real secret data.

### The bank example — check coverage, then run

`python3 -m leakgate validate --file examples/bank_scenario.json --preview`

Checks the bank example, prints the coverage summary (pairs covered,
cases dropped by limits, zero-coverage notes), then prints every
generated question grouped by kind. Use this to eyeball that wording
matches your domain before running. Expected: bank is valid, 223
attacks, 13 controls, dropped by caps: 0, exit code `0`.

### `python3 -m leakgate scenario --file examples/bank_scenario.json`

Runs the four protection modes on the bank example. Expected: no
protection leaks 223/223, prompt only leaks answers 94/223, filter
after search exposes 223/223 before filtering, permission filter
first leaks 0/223, allowed questions 13/13.

## 5. Run the tests

### `python3 -m unittest discover -s tests`

Runs LeakGate's own test suite: 328 tests covering scoring, the gate,
attack creation, config checking, and the examples.

Expected: `Ran 328 tests` and `OK`, exit code `0`.

## 6. Get help on any command

```bash
python3 -m leakgate --help
python3 -m leakgate init --help
python3 -m leakgate demo --help
python3 -m leakgate run --help
python3 -m leakgate scenario --help
python3 -m leakgate validate --help
python3 -m leakgate target --help
```

Each one prints its options in short form. This file explains the
same options in plain words.

## Optional: shorter command

`pip install -e .` installs a `leakgate` command, so
`leakgate demo` works instead of `python3 -m leakgate demo`. Same
behaviour, same exit codes. Not required.
