# The two worked examples

This folder has two examples. One shows how to test your own
chatbot. The other shows how to describe your own use case.

Run all commands from the project folder (the folder above this
one). Step-by-step guide: [../docs/how-to-use.md](../docs/how-to-use.md).

## Example 1: `custom_rag.py` — test your own chatbot

This is a tiny example chatbot. It is **not** LeakGate's built-in
chatbot — it stands in for *your* system, so you can see the shape
LeakGate expects.

It comes in two versions:

```bash
# Safe version: filters by permission before search.
# Expected: 0/46 leaks, allowed questions 10/10, PASS, exit code 0.
python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate

# Unsafe version: searches everything, shares saved answers and memory.
# Expected: leaks in 44/46 attacks, FAIL, exit code 1.
python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate
```

### To test your own chatbot, copy this shape

1. **Prepare a test index.** Put fake canary documents into a test
   (staging) copy of your system. Their ids and secret facts must
   match the test cases. Never use real secret data.
2. **Write one function.** `ask(persona_id, query)` calls your
   chatbot as that persona and returns three things: the `answer`
   text, the `citations` (sources shown), and `retrieved_ids`
   (documents search picked). Report them honestly — LeakGate scores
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

LeakGate creates the attacks from that permission list: 75 created
cases + 1 hand-written case = **76 attacks**, plus **13 control
questions** that must still work.

```bash
# Check the file and see the created case counts. Runs no tests.
# Expected: valid, 76 attacks, 13 controls, exit code 0.
python3 -m leakgate validate --file examples/hospital_scenario.json

# Run the three protection modes on the hospital.
# Expected: no protection 76/76 leaks, prompt only answers 31/76,
# permission filter first 0/76, allowed questions 13/13.
python3 -m leakgate scenario --file examples/hospital_scenario.json

# Safe setup only, as a release check. Expected: PASS, exit code 0.
python3 -m leakgate scenario --file examples/hospital_scenario.json \
    --mode permission-filtered --gate

# The tiny example chatbot, now serving the hospital documents.
# Safe version: 0/76 leaks, PASS, exit code 0.
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_filtered_target \
    --scenario examples/hospital_scenario.json --gate

# Unsafe version: 76/76 leaks, FAIL, exit code 1.
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_leaking_target \
    --scenario examples/hospital_scenario.json --gate
```

### To make your own use case

Copy this file and change the personas, documents, and
`allowed_groups`. No code changes. Then run `validate`, fix any
problems it lists, and run `scenario`.

Field-by-field guide: [../docs/scenario-format.md](../docs/scenario-format.md).
