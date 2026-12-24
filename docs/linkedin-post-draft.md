# LinkedIn post — DRAFT (not posted; Sai approves exact text first)

## Variant 1 — short

An intern asks the company chatbot about HR salaries.

The chatbot should never even see that document. But in many RAG
systems, search finds it first, and we just ask the model nicely
not to reveal it.

So I built LeakGate: it attacks a document chatbot as the wrong
users — intern, contractor, departed employee — and fails the CI
build if restricted documents leak through search, answers,
citations, cache, memory, or stale permissions.

Measured on a real model (gpt-4.1-mini, 58 attacks): relying on
the prompt alone leaked answers in 30/58 attacks. Filtering by
permission before search: 0/58, with allowed users still getting
9/10 correct answers.

It is a small open-source tester, synthetic data, honest limits in
the README. Feedback welcome, especially from people running RAG
in production.

https://github.com/saikamalk/leakgate

## Variant 2 — slightly detailed

Most RAG demos show a chatbot answering questions. I wanted to
check the other side: can it keep a secret?

Picture an intern asking the company chatbot about HR salary
bands. The right answer is not a polite refusal after reading the
salary document — the document should never reach search results,
the model's context, the cache, or a citation for that user.

LeakGate is the tester I built for this. It attacks a chatbot as
different personas and checks every stage: what search saw before
filtering, what was retrieved, what the answer said, and what it
cited. It also tests the quiet failures — a shared cache serving
an HR answer to an intern, conversation memory crossing users,
access removed but still working, a document reclassified as
restricted while old permissions linger.

Some measured numbers, on gpt-4.1-mini with 58 attacks and a
synthetic company: prompt-only protection ("don't reveal
restricted data") still leaked answers 30/58 times — direct asks
were refused, but cache, revocation, and reclassification cases
leaked every time. Permission-filtering before search leaked
0/58, and allowed users still got 9/10 answers right.

You can point it at your own chatbot (Python function or HTTP
API), describe your own documents and roles in one JSON file, and
run it in CI so a leak fails the build.

Honest limits: synthetic data, one model measured so far, and it
checks the effect of permission changes through hooks you provide
— it does not replace real access control.

Repo: https://github.com/saikamalk/leakgate

Built as a learning project. If you run permission-aware RAG in
production, I would genuinely like to hear what it misses.
