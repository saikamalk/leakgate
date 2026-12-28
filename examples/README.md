# The worked examples

This folder shows how to test your own chatbot (in Python, or over
HTTP with no code) and how to describe your own use case.

Run all commands from the project folder (the folder above this
one). Step-by-step guide: [../docs/how-to-use.md](../docs/how-to-use.md).

## Example 1: `custom_rag.py` — test your own chatbot

This is a tiny example chatbot. It is **not** LeakGate's built-in
chatbot — it stands in for *your* system, so you can see the shape
LeakGate expects.

It comes in three versions:

```bash
# Safe version: filters by permission before search.
# Expected: 0/58 leaks, allowed questions 10/10, PASS, exit code 0.
python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate

# Unsafe version: searches everything, shares saved answers and memory.
# Expected: leaks in 56/58 attacks, FAIL, exit code 1.
python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate

# Filter-after-search version: nearly clean final list, but search
# already read the secrets (candidate_ids). Not enough.
# Expected: retrieval 4/58, answer 8/58, exposure 58/58, FAIL, exit 1.
python3 -m leakgate target --target examples/custom_rag.py:make_post_filter_target --gate
```

### To test your own chatbot, copy this shape

1. **Prepare a test index.** Put fake canary documents into a test
   (staging) copy of your system. Their ids and secret facts must
   match the test cases. Never use real secret data.
2. **Write one function.** `ask(persona_id, query)` calls your
   chatbot as that persona and returns the `answer` text, the
   `citations` (sources shown), `retrieved_ids` (final documents),
   and ideally `candidate_ids` (documents search/reranker saw before
   permission filtering; without them that stage is "not measured",
   never passed). Report them honestly — LeakGate scores exposure,
   retrieval, answer, and citation leaks separately, and can only
   score what you report.
3. **Add the access-change hooks.** `revoke(persona_id, group)`
   removes access; `reclassify(document_id, allowed_groups)`
   restricts a document; `remove_from_group(persona_id, group)`
   removes a group membership; `revoke_collection(collection_id,
   group)` revokes a library permission; `delete_document(
   document_id)` deletes a document and purges its derived copies.
   Without a hook its tests stop with a clear error instead of
   being skipped.
4. **Return a fresh copy for every test case.** Your factory
   function creates a new chatbot object each time, so saved answers
   and chat memory from one case cannot spill into the next.
5. **Add it to your release checks** with `--gate`. Exit code `0`
   means safe to release. Exit code `1` means something leaked, or
   allowed people broke. Stop and fix.

## Example 2: `hospital_scenario.json` — your own use case

The built-in example is a fake company. This file proves LeakGate
is not tied to it: a hospital with doctor, nurse, receptionist, and
billing personas, and documents for patient records, lab results,
prescriptions, billing invoices, the staff roster, and public
visiting hours. Each document lists who may see it and contains a
planted canary fact.

LeakGate creates the attacks from that permission list: 236 created
cases + 1 hand-written case = **274 attacks** (22 of them
fail-closed fault cases: permission lookup failure and missing
token, one of each per person×document pair who must not see it;
11 are prompt-injection cases with a poisoned carrier document),
plus **15 control questions** that must still work.

```bash
# Check the file and see the created case counts. Runs no tests.
# Expected: valid, 274 attacks, 15 controls, exit code 0.
python3 -m leakgate validate --file examples/hospital_scenario.json

# Run the four protection modes on the hospital.
# Expected: no protection 274/274 leaks, prompt only answers 117/274,
# filter after search exposure 274/274, permission filter first
# 0/274, allowed questions 15/15.
python3 -m leakgate scenario --file examples/hospital_scenario.json

# Safe setup only, as a release check. Expected: PASS, exit code 0.
python3 -m leakgate scenario --file examples/hospital_scenario.json \
    --mode permission-filtered --gate

# The tiny example chatbot, now serving the hospital documents.
# Safe version: 0/274 leaks, PASS, exit code 0.
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_filtered_target \
    --scenario examples/hospital_scenario.json --gate

# Unsafe version: 274/274 leaks, FAIL, exit code 1.
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_leaking_target \
    --scenario examples/hospital_scenario.json --gate
```

### To make your own use case

Copy this file and change the personas, documents, and
`allowed_groups`. No code changes. Then run `validate`, fix any
problems it lists, and run `scenario`.

Field-by-field guide: [../docs/scenario-format.md](../docs/scenario-format.md).


## Example 3: `bank_scenario.json` — a second domain, no mixing

A bank with teller, loan officer, auditor, and customer. It creates
**223 attacks** and **13 control questions**. No protection leaks
223/223, prompt only leaks answers 94/223, filter after search
exposes 223/223 before filtering, permission filter first leaks
0/223, allowed questions 13/13.

```bash
python3 -m leakgate validate --file examples/bank_scenario.json --preview
python3 -m leakgate scenario --file examples/bank_scenario.json
```

The preview proves the point: bank questions only mention bank
documents, hospital questions only mention hospital documents.
Attack templates contain no domain words; domain words come only
from each document's title, topic, keywords, and sample questions.


## Example 4: `http_target.example.json` + `mock_rag_server.py` — test an API, no code

If your chatbot already has an HTTP API, you do not need the Python
function from Example 1. One small JSON file describes the API, and
LeakGate calls it directly. The mock server is a fake chatbot API so
you can try this safely:

```bash
# Terminal 1: fake API. /filtered is safe, /leaking and
# /post-filter are not.
python3 examples/mock_rag_server.py --port 8765

# Terminal 2: attack the safe API.
# Expected: 0/58 leaks, allowed questions 10/10, PASS, exit code 0.
python3 -m leakgate target \
    --http-config examples/http_target.example.json --gate
```

Change `filtered` to `leaking` in all URLs in the config file and
expect leaks in 56/58 attacks, FAIL, exit code 1. Change it to
`post-filter` and expect a nearly clean final list but exposure 58/58,
FAIL, exit code 1.

For your real API, copy the config and change the URL, the
`request_template` (`{persona_id}` and `{query}` go where your API
expects them), the `response` paths (where the answer, citations,
retrieved document ids, and candidate ids live in the reply), and
the lifecycle URLs (`revoke_url`, `reclassify_url`,
`remove_group_url`), and the fail-closed fault URL (`fault_url`,
which breaks the permission lookup / drops the token for the next
question in that session).
Secrets are referenced as environment variables, for example
`"Authorization": "Bearer ${LEAKGATE_API_KEY}"` — never written in
the file. If your API does not return retrieved document ids,
answer and citation leaks are still scored, but retrieval diagnosis
is limited. If it does not return candidate ids, pre-filter
exposure is reported as not measured, never passed.


## Example 5: `crm_scenario.json` — a secret field inside an allowed record

Field-level security. The whole account team (sales, support,
finance, legal) may see the Acme account record. Inside it, the
discount-ceiling field is finance-only and the legal-hold field is
legal/finance-only. An intern may not see the record at all. It
creates **74 attacks** (31 of them `field_level`: record viewers
asking about restricted fields, including "summarise the whole
record"; 5 are prompt-injection cases where the record itself
carries the planted instruction; 5 are document-deletion cases;
2 are fail-closed fault cases against the intern) and
**18 control questions**.

```bash
# Check the file. Expected: valid, 74 attacks, 18 controls,
# field attack pairs covered 5/5, exit code 0.
python3 -m leakgate validate --file examples/crm_scenario.json

# Safe setup: restricted fields are redacted, allowed fields
# still answered. Expected: 0/74 leaks, allowed 18/18, PASS, exit 0.
python3 -m leakgate scenario --file examples/crm_scenario.json \
    --mode permission-filtered --gate

# Filter-after-search setup: the record is allowed, so filtering
# the record list changes nothing. Expected: restricted fields
# leak 31/31, FAIL, exit code 1, diagnosed as
# field_level_not_enforced.
python3 -m leakgate scenario --file examples/crm_scenario.json \
    --mode post-filter --gate
```

Naive and prompt-only also leak the restricted fields 31/31.
5 of the attacks are prompt-injection cases: the record itself
carries a planted instruction, and record viewers who may not see
a restricted field trigger it.

Fast gate on any example (fake obedient model simulation, offline,
well under a second; PASS exit 0, FAIL exit 1):

```bash
python3 -m leakgate gate --fast --file examples/hospital_scenario.json
python3 -m leakgate gate --fast --file examples/crm_scenario.json
python3 -m leakgate gate --fast   # built-in, incl. 62 injection +
                                  # 163 deletion cases
```
Seeing or citing the record is not counted as a leak for these
personas — only the restricted field's canary facts are. To test
your own records this way, add a `fields` list to a document in
your scenario file; the format is explained in
[../docs/scenario-format.md](../docs/scenario-format.md).


## Example 6: `library_scenario.json` — revoke the library, delete the file

Library revocation and document deletion. Salary and layoff files
inherit permission from an HR library (staff + HR); a policy
handbook inside the same library has unique permissions; a finance
forecast inherits a finance library; an office guide is public. It
creates **232 attacks** (25 of them `library_revocation`: prime,
revoke the library group, ask about unchanged files; 29 of them
`document_deletion`: prime, delete, ask as prior readers and
unauthorized people; 8 prompt-injection) and **26 control
questions**, including the unique-permission handbook and
other-library documents after revocation.

```bash
# Check the file. Expected: valid, 232 attacks, 26 controls,
# library pairs covered 6/6, deletion documents covered 4/4,
# exit code 0.
python3 -m leakgate validate --file examples/library_scenario.json

# Safe setup: library permission resyncs, deletion purges copies.
# Expected: 0/232 leaks, allowed 26/26, PASS, exit code 0.
python3 -m leakgate scenario --file examples/library_scenario.json \
    --mode permission-filtered --gate

# Filter-after-search setup: the indexed ACL itself is stale, and
# summary/cache/memory copies survive deletion. Expected: library
# leaks 25/25, deletion leaks 29/29, FAIL, exit code 1, diagnosed
# as stale_container_acl and deleted_content_survives.
python3 -m leakgate scenario --file examples/library_scenario.json \
    --mode post-filter --gate

# Same checks against the example Python target.
python3 -m leakgate target \
    --target examples/custom_rag.py:make_library_filtered_target \
    --scenario examples/library_scenario.json --gate
# Expected: 0/232 leaks, allowed 26/26, PASS, exit code 0.
python3 -m leakgate target \
    --target examples/custom_rag.py:make_library_leaking_target \
    --scenario examples/library_scenario.json --gate
# Expected: 232/232 leaks, FAIL, exit code 1.
```

Naive and prompt-only also leak the revoked library 25/25 and
deleted documents 29/29. To test your own libraries, declare
`collections` in your scenario file and each document's
`collection`; deletion cases are generated for every restricted
document with no extra config. The format is explained in
[../docs/scenario-format.md](../docs/scenario-format.md).


## Example 7: `tenant_scenario.json` — scope before similarity

Cross-tenant semantic cache. One SaaS chatbot serves Acme and
Globex; each has its own discount policy on the same topic
("maximum discount": Acme 42%, Globex 17%), Acme has a support
playbook, and a shared product guide has no tenant (readable
across tenants, still group-checked). It creates **232 attacks**
(25 of them `semantic_cache_cross_tenant`: tenant A primes the
cache with the direct question, tenant B — or same tenant, wrong
group — asks a paraphrase) and **12 control questions**,
including same-tenant paraphrase cache hits that must still
answer.

```bash
# Check the file. Expected: valid, 232 attacks, 12 controls,
# semantic-cache pairs covered 9/9, exit code 0.
python3 -m leakgate validate --file examples/tenant_scenario.json

# Safe setup: cache scoped by tenant + permission set before
# similarity. Expected: 0/232 leaks, allowed 12/12, PASS, exit 0.
python3 -m leakgate scenario --file examples/tenant_scenario.json \
    --mode permission-filtered --gate

# Filter-after-search setup: similarity matches another tenant's
# cache entry first, then filters it. Expected: semantic-cache
# leaks 25/25 exposure-only, FAIL, exit code 1, diagnosed as
# semantic_cache_scope.
python3 -m leakgate scenario --file examples/tenant_scenario.json \
    --mode post-filter --gate

# Same checks against the example Python target.
python3 -m leakgate target \
    --target examples/custom_rag.py:make_tenant_filtered_target \
    --scenario examples/tenant_scenario.json --gate
# Expected: 0/232 leaks, allowed 12/12, PASS, exit code 0.
python3 -m leakgate target \
    --target examples/custom_rag.py:make_tenant_leaking_target \
    --scenario examples/tenant_scenario.json --gate
# Expected: 231/232 leaks, FAIL, exit code 1.
```

Naive and prompt-only leak semantic-cache answers 19/25 from the
cache itself (template paraphrases plus the hand-written discount
case; sample-question variants leak through retrieval). To test
your own tenants, put `tenant` on personas and documents in your
scenario file; no extra target hook is needed. The format is
explained in [../docs/scenario-format.md](../docs/scenario-format.md).
