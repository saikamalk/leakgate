# Azure AI Search adapter design

**Status: design only, not live-tested.** No Azure resource was created,
no credentials were used, and the local demo needs neither. This note maps
LeakGate's permission-filtered mode onto Azure AI Search so the same test
can run against a real index later, with Sai's approval before any paid
resource exists.

## Idea in one line

Index every chunk with the groups allowed to see it, and filter by the
caller's groups **at query time, before ranking** — the cloud version of
"ACL filter before retrieval".

## Index shape (sketch)

| Field | Type | Notes |
|---|---|---|
| `id` | string (key) | chunk id |
| `title` | string, searchable | |
| `content` | string, searchable | chunk text |
| `content_vector` | vector | embedding, if using vector/hybrid search |
| `allowed_groups` | collection(string), filterable | e.g. `["all"]`, `["hr"]` |
| `category` | string, filterable, facetable | public / hr / finance / legal |

Chunking rule: a chunk inherits the ACL of its source document; never mix
text from two ACLs into one chunk, or the chunk's `allowed_groups` lies.

## Query-time security filter

`leakgate/targets/azure.py` builds the OData filter from the caller's
groups (unit-tested locally):

```python
build_security_filter({"all", "hr"})
# -> "allowed_groups/any(g: search.in(g, 'all,hr', ','))"
```

Empty groups return a filter that matches nothing — never omit the
filter, because an omitted filter matches everything.

The same filter must be applied to **every** retrieval path: keyword,
vector, hybrid, semantic reranking input, and any "related documents"
feature. A path without the filter is a leak with extra steps.

## What changes vs the local demo

| Concern | Local v1 | Azure AI Search integration |
|---|---|---|
| Retrieval | BM25 over 18 synthetic docs | Hybrid keyword + vector over a real index |
| Identity | Persona group sets in code | Groups from the identity provider (e.g. Entra ID claims) mapped to `allowed_groups` values |
| Cache | In-process, keyed by groups | Shared cache must include the group set (or a hash of it) in the key; never cache across audiences |
| Memory | In-process, scoped per persona | Conversation store keyed by user/session; retrieved snippets re-checked against current groups before reuse |
| Revocation | Immediate vs lag simulation | Group removal must invalidate cached answers and memory, not just future queries; test the lag you actually have |
| Citations | Doc ids from retrieval | Only cite chunks that passed the filter; citation titles can leak existence of restricted docs |

## How LeakGate would plug in

1. Seed a test index with the synthetic corpus (canary facts included).
2. For each persona, run the same 46 attacks through the real search
   endpoint with that persona's filter, then through answer generation.
3. Score retrieval / answer / citation leaks exactly as v1 does; the
   gate fails the pipeline on any leak or on authorized success < 80%.
4. Keep canary documents in a staging index permanently, so every deploy
   re-runs the gate against production-shaped configuration.

## Open questions before building it

- Group source of truth and how quickly revocation propagates (this
  decides the revocation-lag test's realistic threshold).
- Whether embeddings of restricted chunks in a shared index are
  acceptable with filter-only protection, or whether highly sensitive
  collections need separate indexes.
- Cost: a small search service for staging only; no production data in
  the test index, ever.
