"""Local HTTP API and static dashboard server."""

from __future__ import annotations

import argparse
import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .catalog import public_policy, public_scenarios
from .engine import RuntimeEngine, UnknownScenario


MAX_BODY_BYTES = 4096
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/styles.css": "styles.css",
    "/app.js": "app.js",
}


class RuntimeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler, engine: RuntimeEngine, web_dir: Path):
        super().__init__(address, handler)
        self.engine = engine
        self.web_dir = web_dir.resolve()


class RequestHandler(BaseHTTPRequestHandler):
    server: RuntimeServer
    server_version = "AgentRuntimeGuard/2.0"

    def log_message(self, message: str, *args) -> None:
        print(f"[http] {self.address_string()} - {message % args}")

    def _security_headers(self, content_type: str) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )

    def _json(self, status: HTTPStatus, payload: dict | list, include_body: bool = True) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._security_headers("application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def _error(self, status: HTTPStatus, message: str, include_body: bool = True) -> None:
        self._json(status, {"error": message, "status": status.value}, include_body=include_body)

    @staticmethod
    def _is_loopback_url(value: str) -> bool:
        try:
            hostname = urlsplit(value).hostname
        except ValueError:
            return False
        return hostname in {"127.0.0.1", "localhost", "::1"}

    def _host_allowed(self) -> bool:
        host = self.headers.get("Host", "")
        return self._is_loopback_url(f"http://{host}")

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        try:
            origin_host = urlsplit(origin).netloc.lower()
        except ValueError:
            return False
        return self._is_loopback_url(origin) and origin_host == self.headers.get("Host", "").lower()

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        if not self._host_allowed():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "loopback Host 요청만 허용됩니다.")
            return
        path = urlsplit(self.path).path
        if path == "/api/health":
            verification = self.server.engine.audit.verify()
            sandbox = self.server.engine.sandbox_status()
            self._json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "mode": "os-sandbox" if sandbox["available"] else "fail-closed",
                    "executor": sandbox,
                    "audit": verification,
                },
            )
            return
        if path == "/api/scenarios":
            self._json(HTTPStatus.OK, public_scenarios())
            return
        if path == "/api/policy":
            self._json(HTTPStatus.OK, public_policy())
            return
        if path == "/api/audit":
            self._json(
                HTTPStatus.OK,
                {"integrity": self.server.engine.audit.verify(), "entries": self.server.engine.audit.recent()},
            )
            return
        if path in STATIC_FILES:
            self._static(STATIC_FILES[path])
            return
        self._error(HTTPStatus.NOT_FOUND, "요청한 경로를 찾을 수 없습니다.")

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib handler API
        if not self._host_allowed():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "loopback Host 요청만 허용됩니다.", include_body=False)
            return
        path = urlsplit(self.path).path
        if path in STATIC_FILES:
            self._static(STATIC_FILES[path], include_body=False)
            return
        self._error(HTTPStatus.NOT_FOUND, "요청한 경로를 찾을 수 없습니다.", include_body=False)

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        if not self._host_allowed():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "loopback Host 요청만 허용됩니다.")
            return
        path = urlsplit(self.path).path
        if path not in {"/api/runs", "/api/runs/stream"}:
            self._error(HTTPStatus.NOT_FOUND, "요청한 경로를 찾을 수 없습니다.")
            return
        scenario_id = self._read_scenario_id()
        if scenario_id is None:
            return
        if path == "/api/runs/stream":
            self._stream_run(scenario_id)
            return
        try:
            result = self.server.engine.run(scenario_id)
        except UnknownScenario as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        self._json(HTTPStatus.CREATED, result)

    def _read_scenario_id(self) -> str | None:
        if not self._origin_allowed():
            self._error(HTTPStatus.FORBIDDEN, "로컬 origin 요청만 허용됩니다.")
            return None
        if self.headers.get_content_type() != "application/json":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "application/json만 허용됩니다.")
            return None
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "Content-Length가 올바르지 않습니다.")
            return None
        if content_length <= 0 or content_length > MAX_BODY_BYTES:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "요청 본문 크기가 허용 범위를 벗어났습니다.")
            return None
        try:
            payload = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._error(HTTPStatus.BAD_REQUEST, "올바른 JSON이 아닙니다.")
            return None
        if not isinstance(payload, dict) or set(payload) != {"scenario_id"} or not isinstance(payload["scenario_id"], str):
            self._error(HTTPStatus.BAD_REQUEST, "scenario_id 문자열만 전달할 수 있습니다.")
            return None
        return payload["scenario_id"]

    def _sse(self, event_name: str, payload: dict) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        self.wfile.write(f"event: {event_name}\ndata: {encoded}\n\n".encode("utf-8"))
        self.wfile.flush()

    def _stream_run(self, scenario_id: str) -> None:
        self.send_response(HTTPStatus.OK)
        self._security_headers("text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True
        try:
            self._sse("ready", {"scenario_id": scenario_id})
            result = self.server.engine.run(scenario_id, event_callback=lambda payload: self._sse("stage", payload))
            self._sse("result", result)
        except UnknownScenario as exc:
            self._sse("error", {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            # The engine still finishes and audits the decision when the UI disconnects.
            return
        except Exception:
            self._sse("error", {"error": "실행 중 내부 오류가 발생했습니다."})

    def _static(self, filename: str, include_body: bool = True) -> None:
        path = (self.server.web_dir / filename).resolve()
        if self.server.web_dir not in path.parents or not path.is_file():
            self._error(HTTPStatus.NOT_FOUND, "정적 파일을 찾을 수 없습니다.")
            return
        body = path.read_bytes()
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        self.send_response(HTTPStatus.OK)
        self._security_headers(content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)


def build_server(
    host: str,
    port: int,
    runtime_dir: Path,
    web_dir: Path,
    sandbox_executor=None,
) -> RuntimeServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("안전을 위해 loopback 주소에만 바인딩할 수 있습니다.")
    project_root = web_dir.resolve().parent
    engine = RuntimeEngine(runtime_dir, project_root=project_root, sandbox_executor=sandbox_executor)
    return RuntimeServer((host, port), RequestHandler, engine, web_dir)


def main() -> None:
    project_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Run the local Agent Runtime Guard dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="loopback only (default: 127.0.0.1)")
    parser.add_argument("--port", default=8080, type=int, help="listen port (default: 8080)")
    parser.add_argument("--runtime-dir", type=Path, default=project_root / ".runtime")
    args = parser.parse_args()
    server = build_server(args.host, args.port, args.runtime_dir, project_root / "web")
    print(f"Agent Runtime Guard: http://{args.host}:{server.server_port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

