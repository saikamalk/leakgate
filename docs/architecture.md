# LeakGate architecture — what goes where

Simple version: LeakGate has five rooms, and each room has one job.

| Package | One-line job |
|---|---|
| `leakgate/core/` | Shared words: data models (`Document`, `Persona`, `AttackCase`, `CaseResult`) and leak scoring + the CI gate. |
| `leakgate/scenarios/` | The test story: the built-in company example (`personas.py`, `corpus.py`, `attacks.py` — 46 attacks + 10 controls), plus `loader.py` (validate a user JSON scenario config) and `generate.py` (auto-generate attacks/controls from any permission matrix). A `Scenario` (in `core/models.py`) is the unit everything else consumes, so the built-in company is just one scenario. |
| `leakgate/system/` | The built-in RAG being tested: BM25 retrieval, the cache/memory/permission seams, and the three engine modes (naive, prompt-only, permission-filtered). |
| `leakgate/targets/` | Plug LeakGate into someone else's RAG (`base.py`), plus optional integrations: Azure AI Search design (`azure.py`, not live-tested) and the MLflow hook (`mlflow_hook.py`, untested). |
| `leakgate/reporting/` | Turn scored results into the text, markdown, and JSON reports. |
| `leakgate/cli.py` | The command line (`demo`, `run`, `scenario`, `validate`, `target`) that wires everything together. |

## Which way do dependencies point?

```
core  <-  scenarios, system, targets, reporting  <-  cli
```

- `core/` depends on nothing else in LeakGate.
- `scenarios/`, `system/`, `targets/`, and `reporting/` may use `core/`
  (and `system/`/`targets/` use `scenarios/` for the case set).
- `cli.py` is the only place that wires all of it together.
- No circular imports: if a new file needs something from a package to
  its right in the diagram, it probably belongs in `core/` instead.

## Old import paths still work

Before v0.3.0 the package was flat (`leakgate/data.py`,
`leakgate/engine.py`, …). Those files are now thin compatibility
shims that re-export from the new homes, so existing imports like
`from leakgate.data import DOCUMENTS` keep working. New code should
import from the subpackages, e.g. `from leakgate.scenarios import
DOCUMENTS`.
