# LeakGate launch checklist

Status 2026-12-24: repo is **public** (v0.11.0, 189 tests, CI
green, GitHub Action pushed in commit 8570e1b). Remaining: PyPI
upload (`rag-leakgate`, packaging ready, not uploaded yet), tagging
`v1` for the Action (use `@main` until then), LinkedIn post (draft
ready, not posted), résumé bullet approval.

**Every remaining public step needs Sai's explicit approval.**
This file is a plan, not permission.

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
      (now 204 attacks and 15 control questions after lifecycle cases)
- [x] Code reorganised into clear folders (version 0.3.0):
      `core/`, `scenarios/`, `system/`, `targets/`, `reporting/`
- [x] Automatic checks on GitHub (CI): tests on Python 3.10, 3.11,
      and 3.12; safe setup must pass the gate; unsafe setups must
      fail it; example chatbot checks; install check
- [x] Repo created and made public 2026-12-24:
      https://github.com/saikamalk/leakgate (description + 15 topics
      set, pinned on Sai's profile)
- [x] CI green on GitHub, Python 3.10/3.11/3.12 — latest verified
      run 51494856856 on commit 8570e1b (Action + packaging)
- [x] CI badge added to the README
- [x] Demo transcript from real terminal output:
      [demo-transcript.md](demo-transcript.md)

- [x] **Terminal GIF for the README top** — `assets/demo.gif`
      (v0.10 numbers: unsafe 58/58 FAIL, prompt-only answer 37/58
      FAIL, post-filter exposure 58/58 FAIL, permission-filtered
      0/58 PASS, then diagnosis), embedded with alt text, renders
      on the public README.
- [x] GitHub Action wrapper (`action.yml` + `scripts/run-action.sh`,
      pushed 8570e1b): 3-line CI adoption, installs from its own
      checkout until PyPI publish; use `saikamalk/leakgate@main`
      until a `v1` tag exists.

## Remaining — each step needs Sai's approval

1. **PyPI publish:** distribution name `rag-leakgate` (plain
   `leakgate` is taken by an unrelated project; import + CLI stay
   `leakgate`). Sai chose the name 2026-12-24; wheel+sdist built and
   twine-checked, **not uploaded yet**. First upload needs an
   account token, then replace with project-scoped; upload is
   Sai/parent step. Docs say "not uploaded yet" until it is live.
2. **Tag `v1`** for the GitHub Action, then switch docs from
   `@main` to `@v1`.
3. **LinkedIn post:** draft ready in
   [linkedin-post-draft.md](linkedin-post-draft.md), not posted;
   Sai approves exact text first. Honest framing: measured
   gpt-4.1-mini numbers, fake data, prior art exists, no
   world-first claim.
4. **Résumé:** add the bullet from
   [resume-bullet.md](resume-bullet.md) only after Sai approves
   the exact wording (still DRAFT).
5. **Pin cleanup** (FieldLock/Acme pins, unpin others) only if Sai
   approves the exact change; LeakGate is already pinned.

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
- [x] Real-LLM run + number-format scoring (version 0.11.0, pushed f7f93fc, CI green): measured gpt-4.1-mini run (122 calls, exponential backoff on 429); canary matching normalises number formatting (485,000 / 4,85,000 / $485,000 / 485000.00 = 485000, partial digit substrings never match) across answer/citation/authorized scoring; saved answers re-scored offline (`examples/run_real_llm.py --rescore`, no new model calls): prompt-only answer leaks 30/58 (exact-matched 14/58), citation 30/58, exposure/retrieval 58/58, allowed 9/10; permission-filtered 0/58, allowed 9/10, gate PASS; 186 tests at that commit, 189 after Action tests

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
removal. Measured on gpt-4.1-mini, prompt-only protection leaked
answers in 30/58 attacks. Permission filtering before search:
0/58, allowed users 9/10."
