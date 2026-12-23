# LeakGate launch checklist — DRAFT, nothing public yet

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
      console script verified (v0.2.0)
- [x] Demo transcript from real output (`docs/demo-transcript.md`)
- [ ] Optional: record a short terminal GIF from the transcript
- [ ] Sai reviews README, demo, interview answers, résumé bullet draft

## Public launch — each step requires Sai approval

1. **Create public GitHub repo** — proposed name `leakgate`
   (check availability first), description: "Permission-aware RAG
   leakage tester — attacks a RAG as different personas and fails the
   build if restricted facts leak through retrieval, citations, cache,
   memory, or revocation lag." Topics: `rag`, `llm`, `security`,
   `evaluation`, `rbac`, `acl`, `python`, `ci`.
2. **Push code + CI**, confirm the workflow goes green on GitHub
   (local CI file is untested on GitHub until then — do not claim
   "CI green" before that).
3. **README assets**: add the terminal GIF/screenshot at the top once
   recorded; add CI badge only after the first green run.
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
