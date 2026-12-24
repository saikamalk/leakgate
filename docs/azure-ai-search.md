# Azure AI Search — roadmap / design (not shipped)

This file explains how LeakGate's safest setup would work on Azure
AI Search, Microsoft's cloud search service.

**Status: roadmap/design only — not a shipped integration, and not
tested live.** What exists today is a unit-tested security-filter
builder (`build_security_filter`) plus this plan. No Azure account
was created, no key was used, and the local demo needs neither.
Building this for real needs approval first, because Azure
resources can cost money. Do not read this page as Azure AI Search
support.

## The idea in one line

Store, with every piece of text, the list of groups allowed to see
it. When a person searches, filter by that person's groups **before**
any ranking happens. It is the cloud version of LeakGate's rule:
remove secret documents before search, not after.

Words used here:

- **Chunk** — one piece of a document. Long documents are split into
  chunks, and search works chunk by chunk.
- **Index** — the searchable store that holds all the chunks.
- **Filter** — a rule that removes chunks before results are ranked.
- **Vector search** — search by meaning, not just by matching words.
  The permission rule must apply here too.
- **ACL** (access control list) — who may see something. Here it is
  the `allowed_groups` list on each chunk.

## What each chunk should store

| Field | What it holds |
|---|---|
| `id` | The chunk's unique name |
| `title` | The document title (searchable) |
| `content` | The chunk text (searchable) |
| `content_vector` | The meaning-based search data, if used |
| `allowed_groups` | Groups allowed to see this chunk, for example `["all"]` or `["hr"]`. Must be filterable |
| `category` | A label like public / hr / finance / legal |

One rule matters most: **a chunk gets the permissions of its source
document, and text from two documents with different permissions must
never be mixed into one chunk.** If they are mixed, the
`allowed_groups` list is lying about part of the text.

## The permission filter

The code in `leakgate/targets/azure.py` builds the filter text from
the asker's groups. This part is tested locally:

```python
build_security_filter({"all", "hr"})
# -> "allowed_groups/any(g: search.in(g, 'all,hr', ','))"
```

In plain words: "only return chunks whose allowed groups include
`all` or `hr`."

Two safety rules:

- If a person has no groups, the filter must match **nothing**.
- Never leave the filter out. No filter means "return everything" —
  that is the leak.

The same filter must be used on **every** search path: keyword
search, meaning-based search, combined search, re-ranking, and any
"related documents" feature. A path without the filter is a leak
with extra steps.

## What changes compared with the local demo

| Topic | Local demo | Real Azure setup |
|---|---|---|
| Search | Simple keyword ranking over 18 fake documents | Keyword + meaning-based search over a real index |
| Who is asking | Fake personas in code | Real groups from the login system (for example Microsoft Entra ID), matched to `allowed_groups` values |
| Cache (saved answers) | Kept separate per group set | A shared cache must include the asker's groups in its key. Never share a saved answer across different audiences |
| Memory | Kept separate per persona | Chat history stored per user; remembered text is checked against current permissions before reuse |
| Revocation (access removed) | Tested as instant vs slow | Removing a group must also clear saved answers and memory, not just future searches. Test the real delay |
| Citations | Document ids from search | Only cite chunks that passed the filter. Even a citation title can reveal that a secret document exists |

## Roadmap: how LeakGate would plug in

1. Create a **test** index. Fill it with the fake documents,
   including the planted canary facts. Never use real secret data.
2. For each persona, run the same 58 attacks through the real Azure
   search, using that persona's filter, then through answer writing.
3. Score leaks the same way as the demo: pre-filter exposure (what
   search/reranker read before filtering, from `candidate_ids`),
   retrieval (final search results), answer, and citation leaks
   counted separately. With the security filter inside the query,
   exposure should be zero by construction — that is the point of
   the design. If the Azure path cannot report candidate ids, that
   stage is "not measured", never passed. The gate fails on any
   leak, or if allowed answers drop below 80%.
4. Keep the canary documents in the test index permanently. Then
   every release re-runs the same attacks against a setup shaped
   like production.

The same steps work with your own scenario file instead of the fake
company.

## Open questions before building this

- Where do group memberships come from, and how fast does removing
  access spread? This decides what revocation delay is realistic to
  demand in the test.
- Is it acceptable for secret chunks to sit in a shared index,
  protected only by the filter? Or do the most sensitive documents
  need their own separate index?
- Cost: a small search service for testing only. No production data
  in the test index, ever.
