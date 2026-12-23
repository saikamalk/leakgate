# Examples

## `custom_rag.py` — plug your own RAG into LeakGate

A tiny, independent in-memory RAG (keyword-overlap retrieval over the
synthetic corpus) that implements the Target interface from
`leakgate/targets/base.py`. It is **not** LeakGate's built-in engine — it shows
what an external system under test looks like.

From the project root:

```bash
# ACL-filtered variant: 0/46 leaks, authorized 10/10, gate passes (exit 0)
python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate

# Unfiltered variant: leaks in 44/46 attacks, gate fails (exit 1)
python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate
```

To test your own RAG, copy this shape:

1. Seed a **staging** index with canary documents whose ids and facts
   match the case set in `leakgate/scenarios/` (never real restricted data).
2. Wrap your retrieval + generation call in
   `ask(persona_id, query) -> {"answer", "citations", "retrieved_ids"}`.
   Report retrieved ids and citations honestly — LeakGate scores
   retrieval, citation, and answer leaks separately, and can only score
   what the target reports.
3. Implement `revoke(persona_id, group)` so the revocation cases can run.
4. Return a **fresh instance per case** from your factory, so cache and
   memory state cannot contaminate the next case.
5. Gate it in CI with `--gate`; a non-zero exit means restricted facts
   reached someone who should not see them, or authorized users broke.

## `hospital_scenario.json` — bring your own use case

A second domain proving LeakGate is not tied to the built-in company:
doctor, nurse, receptionist, and billing personas; patient records,
lab results, prescriptions, billing invoices, staff roster, and public
visiting hours, each with group ACLs and canary facts. LeakGate
generates the attacks from the permission matrix (75 generated + 1
hand-written custom case = 76 attacks, 13 authorized controls).

```bash
# Check the config and see generated case counts (runs nothing)
python3 -m leakgate validate --file examples/hospital_scenario.json

# Built-in modes against the hospital scenario:
# naive 76/76 leaks, prompt-only answers 31/76, filtered 0/76, controls 13/13
python3 -m leakgate scenario --file examples/hospital_scenario.json
python3 -m leakgate scenario --file examples/hospital_scenario.json \
    --mode permission-filtered --gate    # exits 0

# The tiny example RAG above, serving the hospital documents/personas:
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_filtered_target \
    --scenario examples/hospital_scenario.json --gate    # exits 0
python3 -m leakgate target --target examples/custom_rag.py:make_hospital_leaking_target \
    --scenario examples/hospital_scenario.json --gate    # exits 1
```

To define your own domain, copy this file and change the personas,
documents, and `allowed_groups` — no code changes. Schema, generation
rules, caps, and validation behaviour: `docs/scenario-format.md`.
