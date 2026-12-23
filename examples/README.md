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
