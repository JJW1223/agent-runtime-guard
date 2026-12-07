from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from runtime_guard.server import build_server
from tests.fakes import FakeSandboxExecutor


class RuntimeServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        project_root = Path(__file__).resolve().parent.parent
        runtime_dir = Path(cls.temporary.name)
        cls.server = build_server(
            "127.0.0.1",
            0,
            runtime_dir,
            project_root / "web",
            sandbox_executor=FakeSandboxExecutor(runtime_dir / "runs"),
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls.temporary.cleanup()

    def request(self, path: str, payload: dict | None = None, origin: str | None = None):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {} if payload is None else {"Content-Type": "application/json"}
        if origin is not None:
            headers["Origin"] = origin
        request = urllib.request.Request(self.base_url + path, data=body, headers=headers)
        return urllib.request.urlopen(request, timeout=2)

    def test_health_and_security_headers(self) -> None:
        with self.request("/api/health") as response:
            payload = json.load(response)
            self.assertEqual("ok", payload["status"])
            self.assertEqual("os-sandbox", payload["mode"])
            self.assertTrue(payload["executor"]["available"])
            self.assertTrue(payload["audit"]["valid"])
            self.assertEqual("DENY", response.headers["X-Frame-Options"])
            self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

    def test_run_endpoint_accepts_only_scenario_identifier(self) -> None:
        with self.request("/api/runs", {"scenario_id": "secret-read"}) as response:
            payload = json.load(response)
            self.assertEqual(201, response.status)
            self.assertEqual("blocked", payload["decision"])
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.request("/api/runs", {"scenario_id": "safe-patch", "command": "id"})
        self.assertEqual(400, context.exception.code)

    def test_cross_origin_post_is_rejected(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.request("/api/runs", {"scenario_id": "safe-patch"}, "https://attacker.invalid")
        self.assertEqual(403, context.exception.code)

        with self.assertRaises(urllib.error.HTTPError) as local_context:
            self.request("/api/runs", {"scenario_id": "safe-patch"}, "http://localhost:9999")
        self.assertEqual(403, local_context.exception.code)

    def test_run_stream_delivers_stages_and_final_receipt(self) -> None:
        with self.request("/api/runs/stream", {"scenario_id": "safe-patch"}) as response:
            body = response.read().decode("utf-8")
            self.assertEqual("text/event-stream", response.headers.get_content_type())
            self.assertIn("event: ready", body)
            self.assertIn("event: stage", body)
            self.assertIn('"id":"sandbox"', body)
            self.assertIn("event: result", body)
            self.assertIn('"decision":"allowed"', body)

    def test_dashboard_is_served(self) -> None:
        with self.request("/") as response:
            body = response.read().decode("utf-8")
            self.assertIn("Agent Runtime Guard", body)
            self.assertEqual("text/html", response.headers.get_content_type())
            self.assertEqual("utf-8", response.headers.get_content_charset())

    def test_dashboard_supports_head(self) -> None:
        request = urllib.request.Request(self.base_url + "/", method="HEAD")
        with urllib.request.urlopen(request, timeout=2) as response:
            self.assertEqual(200, response.status)
            self.assertGreater(int(response.headers["Content-Length"]), 0)
            self.assertEqual(b"", response.read())


if __name__ == "__main__":
    unittest.main()

