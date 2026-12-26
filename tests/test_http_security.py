"""Security tests for SSRF protection, scheme validation, and redirect blocking."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

import pytest

from ai_surface_auditor.http_client import (
    UnsafeTargetError,
    resolve_and_validate_target,
    safe_request,
    validate_ip_address,
)
from ai_surface_auditor.surface_scanner import scan_url_surface


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/file",
        "http://user:pass@example.com/",
        "http://127.0.0.1:8080/",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]:8080/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/",
    ],
)
def test_ssrf_blocks_dangerous_urls_by_default(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        resolve_and_validate_target(url, allow_private=False)


def test_imds_blocked_even_with_allow_private() -> None:
    for ip in ("169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200"):
        with pytest.raises(UnsafeTargetError):
            validate_ip_address(ip, allow_private=True)


def test_ipv4_mapped_imds_blocked_even_with_allow_private() -> None:
    with pytest.raises(UnsafeTargetError):
        validate_ip_address("::ffff:169.254.169.254", allow_private=True)


def test_scan_url_surface_fails_fast_on_ssrf() -> None:
    with pytest.raises(UnsafeTargetError):
        scan_url_surface("http://169.254.169.254/latest/meta-data/", allow_private=True)


def test_redirect_to_imds_is_blocked() -> None:
    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(UnsafeTargetError, match="cloud metadata"):
            safe_request("GET", f"http://127.0.0.1:{port}/start", allow_private=True)
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_response_size_cap_truncates_safely() -> None:
    class BigHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            payload = b"A" * 4096
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), BigHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        resp = safe_request("GET", f"http://127.0.0.1:{port}/big", max_bytes=256, allow_private=True)
        assert resp.truncated is True
        assert len(resp.body) == 256
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)
