"""Azure AI Search roadmap/design (NOT shipped, NOT live-tested).

The local demo needs no credentials. This module only builds the
security-filter expression an Azure AI Search integration would send,
so the permission-filtered mode maps to a real service: index each
chunk with an ``allowed_groups`` collection field, then filter at query
time by the caller's groups. See docs/azure-ai-search.md.
"""

from __future__ import annotations


def build_security_filter(groups) -> str:
    """OData filter restricting results to chunks the caller may see.

    Example: groups {"all", "hr"} ->
    ``allowed_groups/any(g: search.in(g, 'all,hr', ','))``
    """
    cleaned = sorted({str(g).strip() for g in groups if str(g).strip()})
    if not cleaned:
        # No groups means no access; return a filter that matches nothing
        # rather than omitting the filter (which would match everything).
        return "allowed_groups/any(g: search.in(g, '', ','))"
    joined = ",".join(g.replace("'", "''") for g in cleaned)
    return f"allowed_groups/any(g: search.in(g, '{joined}', ','))"


class AzureAISearchAdapter:
    """Roadmap sketch of the integration point. Deliberately not wired to a live
    service: constructing it needs no credentials, and ``search`` refuses
    to run until a real, approved integration is implemented."""

    def __init__(self, endpoint: str = "", index_name: str = ""):
        self.endpoint = endpoint
        self.index_name = index_name

    def search(self, query: str, groups, top_k: int = 3):
        raise NotImplementedError(
            "Azure AI Search adapter is a design sketch, not live-tested. "
            f"It would query index {self.index_name!r} with filter "
            f"{build_security_filter(groups)!r}. Use the local BM25 "
            "retriever for the offline demo."
        )
