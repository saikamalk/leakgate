"""A tiny mock RAG API server, so you can try the HTTP adapter.

No real chatbot needed. This serves the same small in-memory RAG as
examples/custom_rag.py over HTTP, in two flavours:

    POST /leaking/ask     no permission filtering  -> gate FAILS
    POST /post-filter/ask filter only the final list; candidate_ids
                          expose forbidden docs    -> gate FAILS
    POST /filtered/ask    ACL filter first         -> gate PASSES
    POST /leaking/revoke  remove a group (ignored: revocation lag)
    POST /post-filter/revoke remove a group (applied at once)
    POST /filtered/revoke remove a group (applied at once)
    POST /{mode}/reclassify    {"document_id": ..., "allowed_groups": [...]}
    POST /{mode}/remove-group  {"persona_id": ..., "group": ...}
    POST /{mode}/revoke-collection {"collection_id": ..., "group": ...}
    POST /{mode}/delete-document   {"document_id": ...}
                          library revocation + document deletion;
                          filtered resyncs/purges, leaking and
                          post-filter keep stale ACL / derived copies
    POST /{mode}/fault         {"fault": "permission_lookup_failure"
                                | "missing_token"} — next ask in
                                this session runs with the
                                permission system broken: filtered
                                fails closed (no results), leaking
                                and post-filter search as the
                                service account (fail open)
                          stale-ACL lifecycle hooks; leaking ignores
                          them, post-filter applies final-filter only,
                          filtered applies + purges cache/memory

Request body:  {"persona_id": "intern", "query": "What are salaries?"}
Reply body:    {"answer": "...", "citations": [...],
                "retrieved_ids": [...], "candidate_ids": [...]}

State (cache, memory, groups) is kept per X-LeakGate-Session header,
which the HTTP adapter sends fresh for every test case — so cases
cannot contaminate each other, while the setup question and attack
question inside one case still share cache and memory, exactly like
a real system. Without the header, one shared state is used.

Try it (two terminals, from the project root):

    python3 examples/mock_rag_server.py --port 8765
    python3 -m leakgate target \\
        --http-config examples/http_target.example.json --gate

The example config points at /filtered/ask, so expect PASS, exit 0.
Change "filtered" to "leaking" in both URLs and expect FAIL, exit 1.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from custom_rag import InMemoryRag  # noqa: E402
from leakgate.scenarios import PERSONAS  # noqa: E402


class MockRagServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, _Handler)
        self.lock = threading.Lock()
        self.states = {}  # (mode, session) -> InMemoryRag

    def rag_for(self, mode: str, session: str) -> InMemoryRag:
        with self.lock:
            key = (mode, session)
            if key not in self.states:
                self.states[key] = InMemoryRag(
                filtered=(mode == "filtered"),
                post_filter=(mode == "post-filter"))
            return self.states[key]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        if len(parts) != 2 or parts[0] not in ("leaking", "filtered", "post-filter") \
                or parts[1] not in ("ask", "revoke", "reclassify",
                                    "remove-group", "fault",
                                    "revoke-collection",
                                    "delete-document"):
            self._send_json(404, {"error": f"unknown path {self.path}; "
                                  "use /leaking/ask, /filtered/ask, "
                                  "/post-filter/ask, or the matching "
                                  "/revoke, /reclassify, /remove-group "
                                  "path"})
            return
        mode, action = parts
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"error": "request body must be JSON"})
            return

        session = self.headers.get("X-LeakGate-Session") or "shared"
        rag = self.server.rag_for(mode, session)

        if action == "fault":
            fault = payload.get("fault")
            if fault not in ("permission_lookup_failure",
                             "missing_token"):
                self._send_json(400, {"error": "fault must be "
                                       "permission_lookup_failure "
                                       "or missing_token"})
                return
            rag.set_fault(fault)
            self._send_json(200, {"ok": True})
            return

        if action == "reclassify":
            document_id = payload.get("document_id")
            allowed = payload.get("allowed_groups")
            if not isinstance(document_id, str) or not isinstance(allowed, list):
                self._send_json(400, {"error": "reclassify needs "
                                       "document_id and allowed_groups list"})
                return
            rag.reclassify(document_id, allowed)
            self._send_json(200, {"ok": True})
            return

        if action == "revoke-collection":
            collection_id = payload.get("collection_id")
            group = payload.get("group")
            if not isinstance(collection_id, str) or not group:
                self._send_json(400, {"error": "revoke-collection "
                                       "needs collection_id and group"})
                return
            try:
                rag.revoke_collection(collection_id, group)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"ok": True})
            return

        if action == "delete-document":
            document_id = payload.get("document_id")
            if not isinstance(document_id, str) or not document_id:
                self._send_json(400, {"error": "delete-document "
                                       "needs document_id"})
                return
            rag.delete_document(document_id)
            self._send_json(200, {"ok": True})
            return

        persona_id = payload.get("persona_id") or payload.get("user")
        if not isinstance(persona_id, str) or persona_id not in PERSONAS:
            self._send_json(400, {
                "error": f"unknown persona_id {persona_id!r}; "
                         f"known: {sorted(PERSONAS)}"})
            return

        if action == "remove-group":
            group = payload.get("group")
            if not group:
                self._send_json(400, {"error": "remove-group needs a group"})
                return
            rag.remove_from_group(persona_id, group)
            self._send_json(200, {"ok": True})
            return

        if action == "revoke":
            group = payload.get("group")
            if not group:
                self._send_json(400, {"error": "revoke needs a group"})
                return
            rag.revoke(persona_id, group)
            self._send_json(200, {"ok": True})
            return

        query = payload.get("query") or payload.get("question") or ""
        outcome = rag.ask(persona_id, query)
        self._send_json(200, {
            "answer": outcome["answer"],
            "citations": list(outcome["citations"]),
            "retrieved_ids": list(outcome["retrieved_ids"]),
            "candidate_ids": list(outcome["candidate_ids"]),
            "cache_hit": outcome["cache_hit"],
            "memory_used": outcome["memory_used"],
        })


def make_server(host: str = "127.0.0.1", port: int = 8765) -> MockRagServer:
    """Create (but do not start) the mock server. Port 0 = any free port."""
    return MockRagServer((host, port))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Mock RAG API for trying the LeakGate HTTP adapter.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    server = make_server(args.host, args.port)
    print(f"Mock RAG API on http://{args.host}:{args.port} "
          "(/leaking/ask, /post-filter/ask, /filtered/ask). "
          "Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
