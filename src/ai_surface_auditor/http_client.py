"""SSRF-hardened HTTP client for authorized read-only surface discovery.

Security properties:
- Permits only http:// and https:// schemes.
- Resolves hostnames and validates every resolved IP before opening a socket.
- Always blocks cloud instance metadata endpoints (IMDS) even when allow_private=True.
- Blocks loopback, private, link-local, multicast, reserved, and unspecified IPs
  (including IPv4-mapped IPv6 addresses) unless allow_private=True.
- Connects directly to the validated IP (preventing DNS rebinding between check and connect)
  while preserving the Host header and TLS SNI / certificate verification.
- Re-validates redirects on every hop, caps hop count, and blocks HTTPS -> HTTP downgrades.
- Enforces strict timeouts and response body byte caps.
"""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import ipaddress
import socket
import ssl
from typing import Mapping
from urllib.parse import urljoin, urlparse

ALLOWED_SCHEMES = frozenset({"http", "https"})
CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
DEFAULT_MAX_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_USER_AGENT = "ai-surface-auditor/1.0 (authorized read-only assessment)"


class UnsafeTargetError(ValueError):
    """Raised when a URL fails SSRF / scheme / destination validation."""


@dataclass(slots=True)
class HttpResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    truncated: bool = False

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


def _normalize_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address):
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def validate_ip_address(
    raw_ip: str, *, allow_private: bool = False
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip_obj = _normalize_ip(ipaddress.ip_address(raw_ip.split("%", 1)[0]))
    if ip_obj in CLOUD_METADATA_IPS:
        raise UnsafeTargetError(f"Blocked cloud metadata endpoint: {ip_obj}")
    if not allow_private and (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise UnsafeTargetError(
            f"Blocked non-public destination IP {ip_obj} (pass --allow-private only for authorized internal/lab targets)"
        )
    return ip_obj


def resolve_and_validate_target(
    url: str, *, allow_private: bool = False
) -> tuple[str, str, int, str, str]:
    """Validate URL and return (scheme, hostname, port, path_and_query, pinned_ip)."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError(f"Disallowed URL scheme: {scheme!r}")
    if not parsed.hostname:
        raise UnsafeTargetError(f"Missing hostname in URL: {url!r}")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("Embedded URL credentials are not permitted")

    hostname = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise UnsafeTargetError(f"Invalid port: {port}")

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    try:
        # Handle literal IP addresses without triggering DNS lookup.
        ip_obj = validate_ip_address(hostname, allow_private=allow_private)
        return scheme, hostname, port, path, str(ip_obj)
    except ValueError as exc:
        if isinstance(exc, UnsafeTargetError):
            raise

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"DNS resolution failed for {hostname!r}: {exc}") from exc

    if not infos:
        raise UnsafeTargetError(f"No DNS records resolved for {hostname!r}")

    validated_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0]
        ip_obj = validate_ip_address(raw_ip, allow_private=allow_private)
        validated_ips.append(str(ip_obj))

    return scheme, hostname, port, path, validated_ips[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a validated pinned IP while preserving TLS SNI and cert verification."""

    def __init__(
        self,
        pinned_ip: str,
        sni_hostname: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host=sni_hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _format_host_header(hostname: str, scheme: str, port: int) -> str:
    host_display = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return host_display
    return f"{host_display}:{port}"


def safe_request(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_private: bool = False,
) -> HttpResponse:
    """Execute a safe, SSRF-guarded HTTP(S) request."""
    method_upper = method.upper()
    if method_upper not in {"GET", "HEAD", "POST", "OPTIONS"}:
        raise ValueError(f"Unsupported HTTP method: {method_upper!r}")

    current_url = url
    current_method = method_upper
    current_body = body

    ssl_context = ssl.create_default_context()

    for hop in range(max_redirects + 1):
        scheme, hostname, port, path, pinned_ip = resolve_and_validate_target(
            current_url, allow_private=allow_private
        )
        req_headers = {
            "Host": _format_host_header(hostname, scheme, port),
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "application/json, text/event-stream, text/plain, */*",
            "Connection": "close",
        }
        if headers:
            req_headers.update(headers)
        if current_body is not None and "Content-Length" not in req_headers:
            req_headers["Content-Length"] = str(len(current_body))

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(
                pinned_ip=pinned_ip,
                sni_hostname=hostname,
                port=port,
                timeout=timeout,
                context=ssl_context,
            )
        else:
            conn = http.client.HTTPConnection(host=pinned_ip, port=port, timeout=timeout)

        try:
            conn.request(current_method, path, body=current_body, headers=req_headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status

            if status in {301, 302, 303, 307, 308} and "location" in resp_headers:
                if hop >= max_redirects:
                    raise UnsafeTargetError(f"Exceeded max redirects ({max_redirects})")
                next_url = urljoin(current_url, resp_headers["location"])
                next_scheme = urlparse(next_url).scheme.lower()
                if scheme == "https" and next_scheme == "http":
                    raise UnsafeTargetError("Blocked HTTPS to HTTP redirect downgrade")
                # Validate next target before following; convert POST -> GET on 301/302/303.
                resolve_and_validate_target(next_url, allow_private=allow_private)
                if status in {301, 302, 303} and current_method == "POST":
                    current_method = "GET"
                    current_body = None
                current_url = next_url
                continue

            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            return HttpResponse(
                url=current_url,
                status=status,
                headers=resp_headers,
                body=raw,
                truncated=truncated,
            )
        finally:
            conn.close()

    raise UnsafeTargetError("Redirect handling terminated unexpectedly")
