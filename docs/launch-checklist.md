# LeakGate launch checklist

This file is the plan for making LeakGate public. Nothing here is
public yet. The repo is private and ready for Sai's review.

**Every public step needs Sai's explicit approval before it
happens.** This file is a plan, not permission.

## Done already

- [x] README in simple English: the intern story, what you give and
      get, verified numbers, short quickstart, honest limits
- [x] Step-by-step guide: [how-to-use.md](how-to-use.md) — see it
      work, test your own use case, test your own chatbot
- [x] Full command list moved to [commands.md](commands.md), so the
      README stays short
- [x] Plug-in interface for testing your own chatbot, with a worked
      example ([../examples/custom_rag.py](../examples/custom_rag.py))
- [x] Your-own-use-case support (version 0.4.0): JSON scenario file,
      attacks created from the permission list, hospital example
      with 76 attacks and 13 control questions, 85 tests passing
- [x] Code reorganised into clear folders (version 0.3.0):
      `core/`, `scenarios/`, `system/`, `targets/`, `reporting/`
- [x] Automatic checks on GitHub (CI): tests on Python 3.10, 3.11,
      and 3.12; safe setup must pass the gate; unsafe setups must
      fail it; example chatbot checks; install check
- [x] Private repo created: https://github.com/saikamalk/leakgate
      (private, verified)
- [x] CI green on GitHub for the refactor and scenario commits,
      Python 3.10/3.11/3.12
- [x] CI badge added to the README
- [x] Demo transcript from real terminal output:
      [demo-transcript.md](demo-transcript.md)

## Next step, not done yet

- [ ] **Terminal GIF for the README top** — a short animation of the
      demo running: unsafe setup leaks 46/46, safe setup leaks 0/46.
      This is the next step. It is not recorded yet.
- [ ] Sai reviews the README, how-to-use guide, interview answers,
      and the draft résumé bullet

## Public launch — each step needs Sai's approval

1. **Make the private repo public.** `saikamalk/leakgate` already
   exists, private, with CI green. Suggested topics: `rag`, `llm`,
   `security`, `evaluation`, `rbac`, `acl`, `python`, `ci`.
2. **Re-check CI is green** on the latest commit, right before
   going public.
3. **Add the terminal GIF** at the top of the README, once recorded.
   The CI badge is already there.
4. **Pin plan:** pin FieldLock, LeakGate, and Acme on the GitHub
   profile; unpin Hmlet, which reads like a take-home assignment.
5. **Optional PyPI publish:** `pip install leakgate`. Check the name
   is free first. Use a project-scoped token only.
6. **Optional LinkedIn post:** draft first; Sai approves the exact
   text before posting. Honest framing: measured demo on fake data,
   prompt-only is a simulation, prior art exists, no world-first
   claim.
7. **Résumé:** add the approved bullet from
   [resume-bullet.md](resume-bullet.md) only after the repo is
   public.

## Later, only when Sai says so

- Connect Acme as LeakGate's first real target: attack Acme's tool
  permissions, cross-user memory, and permission removal, with links
  between the two READMEs. Sai's words on 2026-12-23: "First let's
  focus on our new project. Let's connect acme later." Do not start
  until Sai says so.
