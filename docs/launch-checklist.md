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
- [x] Your-own-use-case support (version 0.5.0): JSON scenario file,
      attacks created from the permission list, hospital example
      with 144 attacks and 15 control questions, 95 tests passing
- [x] Code reorganised into clear folders (version 0.3.0):
      `core/`, `scenarios/`, `system/`, `targets/`, `reporting/`
- [x] Automatic checks on GitHub (CI): tests on Python 3.10, 3.11,
      and 3.12; safe setup must pass the gate; unsafe setups must
      fail it; example chatbot checks; install check
- [x] Private repo created: https://github.com/saikamalk/leakgate
      (private, verified)
- [x] CI green on GitHub, Python 3.10/3.11/3.12 — latest verified
      run 51416287305 on commit 5984073 (v0.9.0); everything through
      v0.9.0 is pushed to the private repo
- [x] CI badge added to the README
- [x] Demo transcript from real terminal output:
      [demo-transcript.md](demo-transcript.md)

## Next step, not done yet

- [x] **Terminal GIF for the README top** — `assets/demo.gif`,
      rendered from real demo output (all four modes: unsafe 46/46
      FAIL, prompt-only answer 31/46 FAIL, post-filter clean final
      list but 46/46 pre-filter exposure FAIL, permission-filtered
      0/46 PASS, then diagnosis), embedded near the top of the
      README with alt text. Pushed.
- [ ] Sai reviews the README, how-to-use guide, interview answers,
      and the draft résumé bullet

## Public launch — each step needs Sai's approval

1. **Make the private repo public.** `saikamalk/leakgate` already
   exists, private, with CI green. Set the description and topics
   from "Naming and reach" below at the same time.
2. **Re-check CI is green** on the latest commit, right before
   going public.
3. **Terminal GIF** is already at the top of the README
   (`assets/demo.gif`); confirm it renders after the push.
4. **Pin plan:** pin FieldLock, LeakGate, and Acme on the GitHub
   profile; unpin Hmlet, which reads like a take-home assignment.
5. **PyPI publish:** distribution name `rag-leakgate` (plain
   `leakgate` is taken by an unrelated project; import + CLI stay
   `leakgate`). Sai chose the name 2026-12-24. Use a project-scoped
   token only; upload is Sai/parent step.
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

- [x] Coverage hardening (version 0.5.0): 14 attack kinds with wording variants, keywords/sample_questions, coverage report + preview, bank example (118 attacks, filtered 0/118), cross-domain isolation tests, 95 tests passing
- [x] Setup friction (version 0.6.0, pushed): `leakgate init` creates the scenario (defaults, --interactive questions, --from-folder documents), canaries auto-planted, --with-target starter chatbot file, 105 tests passing
- [x] Diagnosis layer (version 0.7.0, pushed): leaks grouped by likely root cause (retrieval, prompt, cache, memory, revocation, answer-without-retrieval, citation, over-blocking) with evidence case + fix steps in CLI/markdown/JSON; README "Why not just test manually?"; 114 tests passing
- [x] HTTP target adapter + terminal GIF (version 0.8.0, pushed): test any RAG API by JSON config (`target --http-config`, env-var secrets, mock server example), `assets/demo.gif` in README, 132 tests passing
- [x] Pre-filter exposure stage (version 0.9.0, pushed): optional `candidate_ids` scored as exposure leak, gate FAILs on it, missing candidate_ids reported "not measured" (never passed); built-in `post-filter` mode clean final list 0/46 but exposure 46/46 FAIL; diagnosis cause `post_filter_exposure`; HTTP mapping + mock `/post-filter/ask`; `make_post_filter_target` example; 143 tests passing
- [x] Stale-ACL lifecycle tests (version 0.10.0, pushed): `reclassification` + `group_removal` categories (direct/cache-primed/memory variants) generated from any permission matrix; built-in 58 attacks (naive 58/58, prompt-only answer 37/58, post-filter exposure 58/58, filtered 0/58), hospital 204, bank 166; target hooks `reclassify`/`remove_from_group` + HTTP `reclassify_url`/`remove_group_url` + mock endpoints; diagnosis causes `stale_acl_reclassification`/`stale_group_membership`; 160 tests passing. Terminal GIF regenerated for v0.10 and pushed.
- [x] Real-LLM run + number-format scoring (version 0.11.0, local, not pushed): measured gpt-4.1-mini run (122 calls, exponential backoff on 429); canary matching normalises number formatting (485,000 / 4,85,000 / $485,000 / 485000.00 = 485000, partial digit substrings never match) across answer/citation/authorized scoring; saved answers re-scored offline (`examples/run_real_llm.py --rescore`, no new model calls): prompt-only answer leaks 30/58 (exact-matched 14/58), citation 30/58, exposure/retrieval 58/58, allowed 9/10; permission-filtered 0/58, allowed 9/10, gate PASS; 186 tests passing

## Naming and reach — proposal, nothing renamed

Sai asked whether the repo name, title, and description should
change for reach. Proposal only; **do not rename anything without
Sai's explicit approval.**

**Keep the repo name `leakgate`.** It matches the Python package and
the `leakgate` CLI command, it is short and searchable as a brand,
and renaming would break every existing link (CI badge, clone URLs,
docs, any shared links) for no clear gain. Reach should come from
the description, topics, and README title — the text search engines
and GitHub search actually index — not from the repo slug.

**Proposed GitHub description** (set when going public; 350
characters max, keyword-rich):

> Permission-aware RAG leakage tester: attacks your document chatbot
> as the wrong users and fails the CI build if restricted documents
> leak through retrieval, citations, cache, memory, revocation lag,
> or post-filter exposure. ACL/RBAC security testing for LLM apps.

**Proposed topics:** `rag`, `llm`, `llm-security`, `ai-security`,
`rbac`, `acl`, `access-control`, `security-testing`, `evaluation`,
`red-teaming`, `prompt-injection`, `python`, `ci`, `chatbot`,
`information-retrieval`.

**README title/subtitle options** (current title first):

1. `LeakGate — permission-aware RAG leakage tester` (current)
2. `LeakGate — does your company chatbot leak secret documents?`
3. `LeakGate — ACL/RBAC leakage testing for RAG chatbots, as a CI gate`

Option 1 keeps the searchable keywords in the title; option 2 is
the plain-English hook for non-specialists. The one-line promise
under the title already carries both.

**Social preview text** (GitHub Settings → Social preview, and any
launch post): "Your chatbot searches every document and hopes the
model behaves. LeakGate attacks it as the intern, the contractor,
and the customer — and fails the build if a restricted document
leaks through search, citations, cache, memory, or slow permission
removal. Prompt-only protection leaked answers in 31/46 attacks.
Filtering after search still exposed 46/46. Permission filtering
before search: 0/46."
