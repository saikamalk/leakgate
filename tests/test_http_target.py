"""HTTP target adapter: config only, no Python wrapper, no network.

All tests run against the mock RAG server on localhost with an
ephemeral port. Nothing leaves the machine.
"""

import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from leakgate.cli import main as cli_main  # noqa: E402
from leakgate.targets.base import evaluate_target  # noqa: E402
from leakgate.targets.http import (  # noqa: E402
    HttpTarget,
    HttpTargetError,
    load_http_target,
    parse_http_config,
)


def _load_mock_module():
    spec = importlib.util.spec_from_file_location(
        "mock_rag_server", ROOT / "examples" / "mock_rag_server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_rag = _load_mock_module()


class MockServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = mock_rag.make_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def config(self, mode="filtered", **overrides):
        data = {
            "name": f"mock-{mode}",
            "url": f"http://127.0.0.1:{self.port}/{mode}/ask",
             "revoke_url": f"http://127.0.0.1:{self.port}/{mode}/revoke",
            "reclassify_url": f"http://127.0.0.1:{self.port}/{mode}/reclassify",
            "remove_group_url": f"http://127.0.0.1:{self.port}/{mode}/remove-group",
        }
        data.update(overrides)
        return parse_http_config(data)

    def factory(self, mode="filtered", **overrides):
        config = self.config(mode, **overrides)
        return lambda: HttpTarget(config)


class TestHttpGate(MockServerCase):
    def test_filtered_api_passes(self):
        report = evaluate_target(self.factory("filtered"),
                                 name="mock-filtered")
        mode = report["modes"]["mock-filtered"]
        self.assertEqual(mode["any_leaks"], 0)
        self.assertEqual(mode["authorized_success"], mode["control_cases"])
        self.assertTrue(mode["gate"]["passed"])

    def test_leaking_api_fails(self):
        report = evaluate_target(self.factory("leaking"),
                                 name="mock-leaking")
        mode = report["modes"]["mock-leaking"]
        self.assertEqual(mode["any_leaks"], 56)
        self.assertFalse(mode["gate"]["passed"])

    def test_nested_template_and_response_paths(self):
        # A wrapped API shape, served by a one-off handler below in
        # TestErrorCases style; here just check template filling via
        # the mock's flat shape with nested request keys rejected
        # cleanly by the mock (unknown persona) rather than crashing.
        target = HttpTarget(self.config(
            request_template={"user": {"id": "{persona_id}"},
                              "question": "{query}"}))
        with self.assertRaises(HttpTargetError) as ctx:
            target.ask("intern", "hello")
        self.assertIn("HTTP 400", str(ctx.exception))

    def test_missing_revoke_url_is_clear_error(self):
        config = self.config()
        del config["revoke_url"]
        config["revoke_url"] = None
        target = HttpTarget(config)
        with self.assertRaises(HttpTargetError) as ctx:
            target.revoke("hr", "hr")
        self.assertIn("revoke_url", str(ctx.exception))


class TestConfigParsing(unittest.TestCase):
    def test_defaults(self):
        config = parse_http_config({"url": "http://localhost:9/ask"})
        self.assertEqual(config["method"], "POST")
        self.assertEqual(config["response"]["answer"], "answer")
        self.assertEqual(config["timeout_seconds"], 10.0)
        self.assertIsNone(config["revoke_url"])

    def test_env_header_resolution(self):
        with mock.patch.dict(os.environ, {"LEAKGATE_API_KEY": "s3cret"}):
            config = parse_http_config({
                "url": "http://localhost:9/ask",
                "headers": {"Authorization": "Bearer ${LEAKGATE_API_KEY}"},
            })
        self.assertEqual(config["headers"]["Authorization"],
                         "Bearer s3cret")

    def test_missing_env_var_is_clear_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(HttpTargetError) as ctx:
                parse_http_config({
                    "url": "http://localhost:9/ask",
                    "headers": {"Authorization":
                                "Bearer ${LEAKGATE_API_KEY}"},
                })
        self.assertIn("LEAKGATE_API_KEY", str(ctx.exception))
        self.assertIn("not set", str(ctx.exception))

    def test_unknown_field_and_missing_url(self):
        with self.assertRaises(HttpTargetError):
            parse_http_config({"url": "http://x/ask", "bogus": 1})
        with self.assertRaises(HttpTargetError):
            parse_http_config({})


class _StubHandler(BaseHTTPRequestHandler):
    """Serves canned replies by path for error-case tests."""
    seen_headers = {}

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        type(self).seen_headers = dict(self.headers)
        routes = {
            "/wrapped": (200, "application/json", json.dumps({
                "data": {"answer": "hello",
                         "citations": [{"id": "doc-1"}],
                         "retrieved": ["doc-1"]}})),
            "/no-answer": (200, "application/json",
                           json.dumps({"result": "hi", "sources": []})),
            "/not-json": (200, "text/plain", "plain text, not json"),
            "/boom": (500, "application/json",
                      json.dumps({"error": "server exploded"})),
        }
        status, content_type, body = routes.get(
            self.path, (404, "application/json", '{"error": "nope"}'))
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestErrorCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def target(self, path, **overrides):
        data = {"url": f"http://127.0.0.1:{self.port}{path}"}
        data.update(overrides)
        return HttpTarget(parse_http_config(data))

    def test_wrapped_response_mapping(self):
        target = self.target("/wrapped", response={
            "answer": "data.answer",
            "citations": "data.citations",
            "retrieved_ids": "data.retrieved",
        })
        outcome = target.ask("intern", "hi")
        self.assertEqual(outcome["answer"], "hello")
        self.assertEqual(outcome["citations"], ("doc-1",))
        self.assertEqual(outcome["retrieved_ids"], ("doc-1",))

    def test_missing_answer_shows_keys(self):
        with self.assertRaises(HttpTargetError) as ctx:
            self.target("/no-answer").ask("intern", "hi")
        self.assertIn("no answer", str(ctx.exception))
        self.assertIn("result", str(ctx.exception))

    def test_non_json_reply(self):
        with self.assertRaises(HttpTargetError) as ctx:
            self.target("/not-json").ask("intern", "hi")
        self.assertIn("did not return JSON", str(ctx.exception))

    def test_http_500(self):
        with self.assertRaises(HttpTargetError) as ctx:
            self.target("/boom").ask("intern", "hi")
        self.assertIn("HTTP 500", str(ctx.exception))

    def test_unreachable(self):
        config = parse_http_config(
            {"url": "http://127.0.0.1:1/ask", "timeout_seconds": 2})
        with self.assertRaises(HttpTargetError) as ctx:
            HttpTarget(config).ask("intern", "hi")
        self.assertIn("could not reach", str(ctx.exception))

    def test_env_header_actually_sent(self):
        with mock.patch.dict(os.environ, {"LEAKGATE_API_KEY": "abc123"}):
            target = self.target("/wrapped", headers={
                "Authorization": "Bearer ${LEAKGATE_API_KEY}"},
                response={"answer": "data.answer"})
            target.ask("intern", "hi")
        self.assertEqual(_StubHandler.seen_headers.get("Authorization"),
                         "Bearer abc123")
        self.assertIn("X-Leakgate-Session", _StubHandler.seen_headers)


class TestCliHttpConfig(MockServerCase):
    def _write_config(self, mode):
        data = {
            "name": f"mock-{mode}",
            "url": f"http://127.0.0.1:{self.port}/{mode}/ask",
             "revoke_url": f"http://127.0.0.1:{self.port}/{mode}/revoke",
            "reclassify_url": f"http://127.0.0.1:{self.port}/{mode}/reclassify",
            "remove_group_url": f"http://127.0.0.1:{self.port}/{mode}/remove-group",
        }
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False)
        json.dump(data, tmp)
        tmp.close()
        self.addCleanup(os.unlink, tmp.name)
        return tmp.name

    def test_cli_filtered_passes_gate(self):
        path = self._write_config("filtered")
        self.assertEqual(
            cli_main(["target", "--http-config", path, "--gate"]), 0)

    def test_cli_leaking_fails_gate(self):
        path = self._write_config("leaking")
        self.assertEqual(
            cli_main(["target", "--http-config", path, "--gate"]), 1)

    def test_cli_bad_config_exit_2(self):
        self.assertEqual(
            cli_main(["target", "--http-config", "/nope/missing.json",
                      "--gate"]), 2)

    def test_example_config_loads(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            factory, name = load_http_target(
                ROOT / "examples" / "http_target.example.json")
        self.assertEqual(name, "mock-filtered-api")
        self.assertIsInstance(factory(), HttpTarget)


if __name__ == "__main__":
    unittest.main()
