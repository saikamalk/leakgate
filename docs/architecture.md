# How the code is organised

This file explains where each part of LeakGate lives, so a new reader
can find things quickly.

Simple version: LeakGate has five rooms, and each room has one job.

| Folder | Its one job |
|---|---|
| `leakgate/core/` | Shared building blocks: the data types (document, persona, attack case, result), the leak scoring, and the pass/fail gate. |
| `leakgate/scenarios/` | The test stories. The built-in fake company (people, documents, 46 attacks + 10 allowed questions), plus the loader that checks your JSON file, the creator that builds attacks from your permission list, and `starter.py`, which writes a ready-made scenario for `leakgate init` so users never hand-write JSON. |
| `leakgate/system/` | The built-in chatbot being tested: keyword search, the cache (saved answers), the conversation memory, the permission store, and the four protection modes (no protection, prompt only, filter after search, permission filter first). |
| `leakgate/targets/` | Ways to test a chatbot that is not built in: the plug-in interface for your own chatbot (`base.py`), the HTTP adapter that tests any chatbot API from a JSON config with no code (`http.py`), the Azure AI Search design (`azure.py`, not tested live), and the optional MLflow logging extra (`mlflow_hook.py`, untested). |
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
the point: clean final list, 46/46 exposure, gate FAIL.

## Old import paths still work

Before version 0.3.0, all files sat flat in one folder
(`leakgate/data.py`, `leakgate/engine.py`, and so on). Those old
files still exist, but now they only forward to the new rooms. So old
code like `from leakgate.data import DOCUMENTS` keeps working.

New code should import from the rooms directly, for example
`from leakgate.scenarios import DOCUMENTS`.
