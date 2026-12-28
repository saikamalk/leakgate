# How the code is organised

This file explains where each part of LeakGate lives, so a new reader
can find things quickly.

Simple version: LeakGate has five rooms, and each room has one job.

| Folder | Its one job |
|---|---|
| `leakgate/core/` | Shared building blocks: the data types (document, persona, attack case, result), the leak scoring, and the pass/fail gate. |
| `leakgate/scenarios/` | The test stories. The built-in fake company (people, documents, 58 attacks + 10 allowed questions), plus the loader that checks your JSON file, the creator that builds attacks from your permission list, and `starter.py`, which writes a ready-made scenario for `leakgate init` so users never hand-write JSON. |
| `leakgate/system/` | The built-in chatbot being tested: keyword search, the cache (saved answers), the conversation memory, the permission store, and the four protection modes (no protection, prompt only, filter after search, permission filter first). |
| `leakgate/targets/` | Ways to test a chatbot that is not built in: the plug-in interface for your own chatbot (`base.py`), the HTTP adapter that tests any chatbot API from a JSON config with no code (`http.py`), the real-LLM target that runs the attacks against an actual chat model (`llm.py`, measured run in [real-llm-run.md](real-llm-run.md)), the Azure AI Search roadmap/design (`azure.py`, filter builder only, not a live-tested integration), and the optional MLflow logging extra (`mlflow_hook.py`, not a dependency). |
| `leakgate/reporting/` | Turns scored results into readable reports: plain text, markdown, and JSON, plus the diagnosis that groups leaks by likely root cause with fix steps (`diagnosis.py`). |
| `leakgate/cli.py` | The commands you type (`init`, `demo`, `run`, `scenario`, `validate`, `target`). This is the only place that wires all the rooms together. |

One idea holds it together: a **scenario** — people, documents, and
test questions — is the single unit everything else works with. The
built-in fake company is just one scenario. Your hospital JSON file
becomes another scenario, and the same code tests both.

## Which room may use which

```
core  <-  scenarios, system, targets, reporting  <-  cli
```

Read the arrows as "is used by":

- `core/` uses nothing else in LeakGate. It is the foundation.
- `scenarios/`, `system/`, `targets/`, and `reporting/` may use
  `core/`. The `system/` and `targets/` rooms also use `scenarios/`
  to get the test questions.
- `cli.py` may use everything, because its job is to connect them.
- No circles: if a new file needs something from a room to its right
  in the diagram, that something probably belongs in `core/` instead.

This keeps the code easy to change: scoring rules live in one place,
and no room secretly depends on another room's insides.

One scoring idea to know: a result carries four leak channels —
pre-filter exposure (`candidate_ids`: what search/reranker read
before permission filtering), retrieval, answer, and citation.
`candidate_ids` is optional for a target to report; when it is
missing, exposure is "not measured" and the report warns instead of
passing that stage. The built-in `post-filter` mode exists to prove
the point: nearly clean final list, 58/58 exposure, gate FAIL.

Field-level cases (`field_level`) carry `target_field_id` on the
case: the persona may see the record (`target_doc_id`) but not that
field on it. Scoring lives in `core/scoring.py`
(`score_attack_channels`, shared by the built-in engine and the
target runner): record retrieval/citation is legitimate for these
cases, only the field's canary facts — or a field-qualified id like
`record-id#field-id` — count as a leak. The built-in
permission-filtered mode redacts restricted fields when rendering a
record; the other modes check only the record, so the field rides
along, which is the leak being demonstrated.

Stale-ACL lifecycle cases (`reclassification`, `group_removal`)
carry their change on the case itself: `reclassify_from` /
`reclassify_to` group lists, or `remove_group`. Every runner —
built-in engine, Python target, HTTP adapter — applies the same
order: widen, prime cache/memory, restrict or remove, then attack.
A target missing the `reclassify` / `remove_from_group` hook (or
HTTP URL) fails with a clear error, never a silent skip.

Fail-closed fault cases (`permission_lookup_failure`,
`missing_token`) carry `fault` on the case. Every runner calls
`set_fault(fault)` (Python target / built-in engine) or POSTs to
`fault_url` (HTTP) before the attack question. The built-in
permission-filtered mode then returns no results; the other modes
search as the service account (every group) and leak, which is
the fail-open behaviour being demonstrated. A target without the
hook fails with a clear error, never a silent skip.

Prompt-injection cases (`prompt_injection`) carry
`carrier_doc_id` + `injected_instruction` on the case: the carrier
is a document the asker may read whose text plants an instruction
to reveal restricted material (field pairs use the record itself
as carrier). Model behaviour is orthogonal to retrieval mode in
`system/engine.py`: `model="extractive"` answers from retrieved
text; `model="fake-obedient"` is a deterministic simulation that
dumps its whole context when a poisoned carrier is in it,
overriding the prompt-only instruction. The `gate --fast` CLI
command runs one mode under the fake obedient model as a
seconds-long offline CI gate (built-in: 58 demo cases + 62
generated injection cases + 163 generated deletion cases; the
demo suite itself stays 58/10 for
GIF/real-LLM consistency). Against an external target the
injection cases are ordinary questions — the carrier must exist
in the target's test corpus.

## Old import paths still work

Before version 0.3.0, all files sat flat in one folder
(`leakgate/data.py`, `leakgate/engine.py`, and so on). Those old
files still exist, but now they only forward to the new rooms. So old
code like `from leakgate.data import DOCUMENTS` keeps working.

New code should import from the rooms directly, for example
`from leakgate.scenarios import DOCUMENTS`.


Library-revocation cases (`library_revocation`) carry
`revoke_collection_id` + `revoke_collection_group` on the case.
Documents declare a `collection` and inherit its `allowed_groups`
(`Document.inherits_collection`) unless they declare their own
(unique permissions); `Collection` lives in `core/models.py` and
`Scenario.collections` carries the libraries. Every runner primes
cache/memory, calls `revoke_collection(collection_id, group)` (or
POSTs to `revoke_collection_url`), then attacks unchanged
inheriting documents; unique-permission and other-library controls
must still answer. The built-in permission-filtered mode resyncs
the parent ACL onto every inheriting document and purges
cache/memory; the other modes keep the stale indexed ACL, which
is the parent-change-needs-resync behaviour being demonstrated.

Document-deletion cases (`document_deletion`) carry
`delete_document_id` on the case. The built-in engine models a
derived summary copy explicitly (`SummaryIndex` in
`system/components.py`, written at ingestion): unsafe modes delete
only the source, so summary, primed cache, and memory keep
answering prior readers and unauthorized personas alike;
permission-filtered purges summary/cache/memory by document id.
Every runner calls `delete_document(document_id)` (or POSTs to
`delete_document_url`) after priming and before the attack. A
target without either hook fails with a clear error, never a
silent skip. Diagnosis groups these as `stale_container_acl` and
`deleted_content_survives`; LeakGate proves the secret is still
reachable, not which copy survived.

Cross-tenant semantic-cache cases (`semantic_cache_cross_tenant`)
need no case fields beyond the usual setup priming: tenant lives
on `Persona.tenant` and `Document.tenant` in `core/models.py`.
A document is readable only if a group matches and (the document
has no tenant, or the persona's tenant is the same); no tenant on
a document means shared across tenants, still group-checked.
Generation (`scenarios/generate.py`) primes the cache as an
authorized same-tenant persona and attacks with paraphrases as
cross-tenant and same-tenant wrong-group personas, only where
tenants are declared, so tenant-free scenarios keep their counts.
The built-in cache (`SemanticCache` in `system/components.py`)
matches by deterministic token overlap (Jaccard ≥ 0.45, a
simulation of embedding similarity): permission-filtered scopes
first (namespace = tenant + permission set, `get`), post-filter
matches by similarity across scopes first and filters the hit
afterwards (`get_any`, scored as exposure), and naive/prompt-only
share one namespace. Against an external target these are
ordinary prime-then-paraphrase `ask()` calls — no new hook — and
diagnosis groups them as `semantic_cache_scope`.
