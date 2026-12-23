# LeakGate launch checklist — private repo ready for Sai's review, nothing public yet

Every public step below **requires Sai's explicit approval** before it
happens. This file is a plan, not a record of anything done.

## Before launch (local, can be done without approval)

- [x] README: 10-second story, quickstart, verified numbers, honest
      limits, prior-art note, differentiation vs Acme/Hmlet
- [x] Generic Target interface + worked example (`examples/custom_rag.py`)
- [x] CI workflow file (`.github/workflows/ci.yml`): tests on
      Python 3.10/3.11/3.12, permission-filtered gate pass, naive and
      prompt-only expected-fail checks, example target checks, packaging
- [x] Packaging sanity: `pip install -e .` in a clean venv, `leakgate`
      console script verified (v0.3.0)
- [x] Demo transcript from real output (`docs/demo-transcript.md`)
- [ ] Optional: record a short terminal GIF from the transcript
- [x] Private repo created: https://github.com/saikamalk/leakgate
      (Private verified, all 31 files on main)
- [x] CI green on GitHub: Python 3.10/3.11/3.12, run
      https://github.com/saikamalk/leakgate/actions/runs/51401063765
      (first run failed at setup — Python 3.9 unavailable on the
      runner; matrix moved to 3.10-3.12, fail-fast off)
- [x] CI badge added to README
- [x] Refactored into subpackages (v0.3.0): `core/`, `scenarios/`,
      `system/`, `targets/`, `reporting/`, with compatibility shims
      at the old flat paths; see `docs/architecture.md`. Local
      verification done; push + CI re-confirmation still pending
- [x] User-defined scenarios (v0.4.0): JSON config loader with strict
      validation, attacks auto-generated from the permission matrix,
      hospital example domain (`examples/hospital_scenario.json`,
      76 attacks + 13 controls), `scenario`/`validate` CLI commands,
      `target --scenario`; built-in demo numbers unchanged, 85 tests.
      Local only so far; push + CI re-confirmation pending
- [ ] Sai reviews README, demo, interview answers, résumé bullet draft

## Public launch — each step requires Sai approval

1. **Make the private repo public** — `saikamalk/leakgate` already
   exists (private, CI green), description: "Permission-aware RAG
   leakage tester — attacks a RAG as different personas and fails the
   build if restricted facts leak through retrieval, citations, cache,
   memory, or revocation lag." Topics: `rag`, `llm`, `security`,
   `evaluation`, `rbac`, `acl`, `python`, `ci`.
2. **Code + CI already pushed and green** (see above); re-confirm
   the latest run is green immediately before going public.
3. **README assets**: add the terminal GIF/screenshot at the top once
   recorded; CI badge already added.
4. **Pin plan**: pin FieldLock, LeakGate, Acme; unpin Hmlet
   (reads as a take-home). Requires Sai approval.
5. **Optional PyPI**: publish `leakgate` (check name availability;
   project-scoped token only). Requires Sai approval.
6. **Optional LinkedIn post**: draft first, Sai approves exact text
   before posting. Honest framing: measured synthetic demo, prompt-only
   is a simulation, prior art exists — no world-first claim.
7. **Résumé**: add the approved bullet from `docs/resume-bullet.md`
   only after the repo is public.

## Later phase (deferred by Sai, 2026-12-23)

- Connect Acme as LeakGate's first real target: adapter/case study
  attacking Acme's tool-level RBAC, cross-user memory, and revocation,
  with cross-links in both READMEs. Sai's words: "First let's focus on
  our new project. Let's connect acme later." Do not start until Sai
  says so.
