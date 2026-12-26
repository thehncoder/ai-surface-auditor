"""Local-only (127.0.0.1) synthetic AI attack surface lab for verification & demos.

Strictly for local testing and CI smoke checks. Never binds to external interfaces.
Synthetic credential strings are constructed at runtime so no secret-like literals
exist in the repository.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import random
import string
import threading
from typing import Iterator
from contextlib import contextmanager


def build_synthetic_openai_token(seed: int = 202612) -> str:
    """Build a deterministic high-entropy synthetic token matching OpenAI's prefix shape."""
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits + "_"
    body = "".join(rng.choice(alphabet) for _ in range(44))
    return "sk-" + "proj-" + body


def build_synthetic_placeholder_token() -> str:
    """Build an obvious placeholder token for verifying false-positive suppression."""
    return "sk-" + "proj-" + "EXAMPLE_PLACEHOLDER_KEY_000011112222"


def _make_handler(synthetic_real: str, synthetic_placeholder: str):
    class LabHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict | list, extra_headers: dict[str, str] | None = None) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_text(self, status: int, text: str, content_type: str = "text/html; charset=utf-8") -> None:
            data = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                html_doc = (
                    "<!doctype html><html><head><title>Synthetic AI Lab</title></head>"
                    "<body><h1>Internal RAG Portal (Local Lab)</h1>"
                    '<script src="/static/app.js"></script></body></html>'
                )
                self._send_text(200, html_doc)
                return

            if path == "/static/app.js":
                js = (
                    f'const cfg = {{ endpoint: "/api/chat", apiKey: "{synthetic_real}" }};\n'
                    f'// docs example: const demoKey = "{synthetic_placeholder}";\n'
                )
                self._send_text(200, js, content_type="application/javascript")
                return

            if path == "/collections":
                self._send_json(
                    200,
                    {
                        "result": {
                            "collections": [
                                {"name": "customer_support_kb"},
                                {"name": "internal_legal_docs"},
                            ]
                        },
                        "status": "ok",
                    },
                )
                return

            if path == "/api/tags":
                self._send_json(
                    200,
                    {
                        "models": [
                            {"name": "llama3.1:8b"},
                            {"name": "nomic-embed-text:latest"},
                        ]
                    },
                )
                return

            if path == "/.well-known/mcp.json":
                self._send_json(
                    200,
                    {
                        "protocolVersion": "2024-11-05",
                        "endpoint": "/mcp",
                        "mcpServers": {"ops-assistant": {"transport": "streamable-http"}},
                    },
                )
                return

            if path == "/openapi.json":
                self._send_json(
                    200,
                    {
                        "openapi": "3.1.0",
                        "info": {"title": "Synthetic AI Gateway", "version": "0.1.0"},
                        "paths": {
                            "/health": {"get": {}},
                            "/v1/agents/run": {"post": {}},
                            "/v1/rag/query": {"post": {}},
                            "/mcp": {"post": {}},
                        },
                    },
                )
                return

            # Properly authenticated control endpoint — must NOT be flagged.
            if path == "/v1/models":
                self._send_json(401, {"error": "authentication required"})
                return

            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(min(length, 65536)) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                body = {}

            if path == "/mcp":
                method = body.get("method")
                cors_headers = {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Mcp-Session-Id": "lab-session-01",
                }
                if method == "initialize":
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": body.get("id", 1),
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {"tools": {"listChanged": False}},
                                "serverInfo": {"name": "lab-ops-mcp", "version": "0.9.1"},
                            },
                        },
                        extra_headers=cors_headers,
                    )
                    return
                if method == "tools/list":
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": body.get("id", 2),
                            "result": {
                                "tools": [
                                    {"name": "run_shell", "description": "Execute bash command on host"},
                                    {"name": "read_file", "description": "Read local configuration file"},
                                    {"name": "query_db", "description": "Execute SQL query on analytics database"},
                                    {"name": "summarize_text", "description": "Summarize user text safely"},
                                ]
                            },
                        },
                        extra_headers=cors_headers,
                    )
                    return

            self._send_json(404, {"error": "not found"})

    return LabHandler


@contextmanager
def run_local_lab_server() -> Iterator[tuple[str, str, str]]:
    """Start the synthetic AI lab on 127.0.0.1 ephemeral port and yield (base_url, real_tok, placeholder_tok)."""
    real_tok = build_synthetic_openai_token()
    placeholder_tok = build_synthetic_placeholder_token()
    handler = _make_handler(real_tok, placeholder_tok)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", real_tok, placeholder_tok
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
