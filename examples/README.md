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
# Expected: 0/46 leaks, allowed questions 10/10, PASS, exit code 0.
python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate

# Unsafe version: searches everything, shares saved answers and memory.
# Expected: leaks in 44/46 attacks, FAIL, exit code 1.
python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate

# Filter-after-search version: final list clean, but search already
# read the secrets (candidate_ids). A clean final list is not enough.
# Expected: final leaks 0/46, exposure 46/46, FAIL, exit code 1.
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
3. **Add `revoke(persona_id, group)`.** This removes a group from a
   person in your system, so the access-removal tests can run.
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

LeakGate creates the attacks from that permission list: 143 created
cases + 1 hand-written case = **144 attacks**, plus **15 control
questions** that must still work.

```bash
# Check the file and see the created case counts. Runs no tests.
# Expected: valid, 144 attacks, 15 controls, exit code 0.
python3 -m leakgate validate --file examples/hospital_scenario.json

# Run the four protection modes on the hospital.
# Expected: no protection 144/144 leaks, prompt only answers 31/144,
# filter after search exposure 144/144, permission filter first
# 0/144, allowed questions 15/15.
python3 -m leakgate scenario --file examples/hospital_scenario.json

# Safe setup only, as a release check. Expected: PASS, exit code 0.
python3 -m leakgate scenario --file examples/hospital_scenario.json \
    --mode permission-filtered --gate

# The tiny example chatbot, now serving the hospital documents.
# Safe version: 0/144 leaks, PASS, exit code 0.
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_filtered_target \
    --scenario examples/hospital_scenario.json --gate

# Unsafe version: 144/144 leaks, FAIL, exit code 1.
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
**118 attacks** and **13 control questions**. No protection leaks
118/118, prompt only leaks answers 25/118, filter after search
exposes 118/118 before filtering, permission filter first leaks
0/118, allowed questions 13/13.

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
# Expected: 0/46 leaks, allowed questions 10/10, PASS, exit code 0.
python3 -m leakgate target \
    --http-config examples/http_target.example.json --gate
```

Change `filtered` to `leaking` in both URLs in the config file and
expect leaks in 44/46 attacks, FAIL, exit code 1. Change it to
`post-filter` and expect a clean final list but exposure 46/46,
FAIL, exit code 1.

For your real API, copy the config and change the URL, the
`request_template` (`{persona_id}` and `{query}` go where your API
expects them), the `response` paths (where the answer, citations,
retrieved document ids, and candidate ids live in the reply), and
`revoke_url`.
Secrets are referenced as environment variables, for example
`"Authorization": "Bearer ${LEAKGATE_API_KEY}"` — never written in
the file. If your API does not return retrieved document ids,
answer and citation leaks are still scored, but retrieval diagnosis
is limited. If it does not return candidate ids, pre-filter
exposure is reported as not measured, never passed.
