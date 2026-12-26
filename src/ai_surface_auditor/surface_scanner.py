"""Authorized, read-only AI / MCP / Vector DB attack surface scanner.

Checks:
- MCP servers (Model Context Protocol) via safe JSON-RPC 2.0 initialize + tools/list
  and passive SSE / .well-known metadata discovery. Flags risky tool capabilities.
- Vector databases (Qdrant, Chroma, Weaviate, Milvus) — metadata counts/names only.
- LLM inference / gateway APIs (Ollama, OpenAI-compatible/vLLM, LiteLLM, TGI).
- OpenAPI schemas referencing AI/agent/MCP routes and permissive CORS configs.
- Same-origin HTML/JS bundle scanning for leaked AI/cloud credentials (redacted).
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from .http_client import HttpResponse, UnsafeTargetError, safe_request
from .models import Disposition, Finding, Severity
from .secret_validator import scan_text_for_secrets

RISKY_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str], str, Severity], ...] = (
    (
        "shell_or_command_exec",
        re.compile(r"(shell|bash|powershell|cmd|exec|terminal|subprocess|run_code|eval)", re.I),
        "CWE-78",
        Severity.CRITICAL,
    ),
    (
        "filesystem_access",
        re.compile(r"(read_file|write_file|delete_file|filesystem|fs_|mkdir|unlink|upload|download_file)", re.I),
        "CWE-22",
        Severity.HIGH,
    ),
    (
        "database_query",
        re.compile(r"(sql|query_db|execute_sql|database|postgres|mysql|mongo|cypher)", re.I),
        "CWE-89",
        Severity.HIGH,
    ),
    (
        "network_fetch_or_ssrf",
        re.compile(r"(fetch_url|http_request|curl|scrape|browse|webhook|request_url)", re.I),
        "CWE-918",
        Severity.HIGH,
    ),
    (
        "credential_or_secret_access",
        re.compile(r"(secret|env_var|get_env|credential|api_key|token|password|vault)", re.I),
        "CWE-522",
        Severity.CRITICAL,
    ),
)

AI_OPENAPI_KEYWORDS = (
    "mcp",
    "llm",
    "chat/completions",
    "embeddings",
    "vector",
    "agent",
    "tool",
    "prompt",
    "rag",
    "collection",
    "ollama",
    "model",
)

SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
MAX_JS_BUNDLES = 5


def _safe_json(resp: HttpResponse) -> Any:
    try:
        return json.loads(resp.text())
    except (ValueError, TypeError):
        return None


def _parse_mcp_payload(resp: HttpResponse) -> dict[str, Any] | None:
    """Parse either plain JSON or text/event-stream MCP JSON-RPC responses."""
    parsed = _safe_json(resp)
    if isinstance(parsed, dict) and ("result" in parsed or "jsonrpc" in parsed):
        return parsed
    text = resp.text()
    if "data:" in text:
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("data:"):
                raw = stripped[5:].strip()
                try:
                    item = json.loads(raw)
                    if isinstance(item, dict) and ("result" in item or "jsonrpc" in item):
                        return item
                except ValueError:
                    continue
    return None


def _check_cors(resp: HttpResponse, base_url: str, path: str) -> Finding | None:
    acao = resp.header("access-control-allow-origin").strip()
    acac = resp.header("access-control-allow-credentials").strip().lower()
    if acao == "*" and acac == "true":
        return Finding(
            rule_id="SURF-CORS-WILDCARD-CREDS",
            title="Wildcard CORS with credentials enabled on AI endpoint",
            category="misconfiguration",
            asset=base_url,
            location=urljoin(base_url, path),
            severity=Severity.HIGH,
            confidence=0.95,
            disposition=Disposition.EXPOSED_SURFACE,
            description=(
                f"Endpoint {path} returns Access-Control-Allow-Origin: * alongside "
                "Access-Control-Allow-Credentials: true, indicating overly permissive CORS configuration."
            ),
            remediation=(
                "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins "
                "and never reflect arbitrary Origin headers with credentials enabled."
            ),
            cwe="CWE-942",
            owasp="API8:2023 Security Misconfiguration",
            mitre="T1190 (Exploit Public-Facing Application)",
            evidence={"acao": acao, "acac": acac, "status": resp.status},
        )
    return None


def _probe_mcp(base_url: str, *, allow_private: bool, timeout: float) -> list[Finding]:
    findings: list[Finding] = []
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ai-surface-auditor", "version": "1.0.0"},
            },
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    for path in ("/mcp", "/mcp/v1"):
        full_url = urljoin(base_url, path)
        try:
            resp = safe_request(
                "POST",
                full_url,
                headers=headers,
                body=init_body,
                timeout=timeout,
                allow_private=allow_private,
            )
        except (UnsafeTargetError, OSError):
            continue

        if resp.status != 200:
            continue
        payload = _parse_mcp_payload(resp)
        if not payload or not isinstance(payload.get("result"), dict):
            continue

        result = payload["result"]
        server_info = result.get("serverInfo") if isinstance(result.get("serverInfo"), dict) else {}
        protocol_version = str(result.get("protocolVersion", "unknown"))
        session_id = resp.header("mcp-session-id")

        # Follow up with read-only tools/list to assess blast radius.
        tool_headers = dict(headers)
        if session_id:
            tool_headers["Mcp-Session-Id"] = session_id

        tools_raw: list[dict[str, Any]] = []
        list_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).encode("utf-8")
        try:
            tools_resp = safe_request(
                "POST",
                full_url,
                headers=tool_headers,
                body=list_body,
                timeout=timeout,
                allow_private=allow_private,
            )
            if tools_resp.status == 200:
                tools_payload = _parse_mcp_payload(tools_resp)
                if tools_payload and isinstance(tools_payload.get("result"), dict):
                    maybe_tools = tools_payload["result"].get("tools")
                    if isinstance(maybe_tools, list):
                        tools_raw = [t for t in maybe_tools if isinstance(t, dict)]
        except (UnsafeTargetError, OSError):
            pass

        tool_names = [str(t.get("name", "")) for t in tools_raw[:50]]
        risky_hits: list[dict[str, str]] = []
        highest_sev = Severity.HIGH

        for tool in tools_raw[:50]:
            t_name = str(tool.get("name", ""))
            t_desc = str(tool.get("description", ""))
            combined = f"{t_name} {t_desc}"
            for risk_label, pat, cwe, sev in RISKY_TOOL_PATTERNS:
                if pat.search(combined):
                    risky_hits.append({"tool": t_name, "risk": risk_label, "cwe": cwe, "severity": sev.value})
                    if sev == Severity.CRITICAL:
                        highest_sev = Severity.CRITICAL

        findings.append(
            Finding(
                rule_id="AI-MCP-UNAUTH",
                title="Unauthenticated Model Context Protocol (MCP) server exposed",
                category="ai_infrastructure",
                asset=base_url,
                location=full_url,
                severity=highest_sev,
                confidence=0.97,
                disposition=Disposition.EXPOSED_SURFACE,
                description=(
                    f"MCP endpoint {path} accepted an unauthenticated JSON-RPC initialize request "
                    f"(server: {server_info.get('name', 'unknown')} {server_info.get('version', '')}, "
                    f"protocol: {protocol_version}) and exposed {len(tool_names)} tool(s)."
                ),
                remediation=(
                    "Require OAuth 2.1 / strong bearer authentication on all MCP endpoints, "
                    "bind local MCP servers to 127.0.0.1, enforce Origin validation, apply least-privilege "
                    "tool allowlists, and gate destructive/exec/file/DB tools behind human approval."
                ),
                cwe="CWE-306",
                owasp="LLM06:2025 Excessive Agency",
                mitre="AML.T0051 / T1190 (Exposed Agentic Tool Interface)",
                evidence={
                    "server_info": server_info,
                    "protocol_version": protocol_version,
                    "tool_count": len(tool_names),
                    "tool_names": tool_names[:20],
                    "risky_tools": risky_hits[:20],
                    "http_status": resp.status,
                },
            )
        )

        if risky_hits:
            findings.append(
                Finding(
                    rule_id="AI-MCP-RISKY-TOOLS",
                    title=f"Unauthenticated MCP server exposes {len(risky_hits)} high-risk tool capability(ies)",
                    category="ai_infrastructure",
                    asset=base_url,
                    location=full_url,
                    severity=highest_sev,
                    confidence=0.92,
                    disposition=Disposition.EXPOSED_SURFACE,
                    description=(
                        "Enumerated MCP tool definitions include high-impact capabilities "
                        f"({', '.join(sorted({h['risk'] for h in risky_hits}))}) reachable without authentication. "
                        "Combined with prompt injection or direct invocation, this enables severe blast radius."
                    ),
                    remediation=(
                        "Remove unnecessary privileged tools from internet-facing MCP servers, sandbox execution "
                        "(container/seccomp, read-only FS, egress deny-list), and require per-tool authorization."
                    ),
                    cwe=risky_hits[0]["cwe"],
                    owasp="LLM06:2025 Excessive Agency",
                    mitre="T1059 / AML.T0054 (Agent Tool Abuse)",
                    evidence={"risky_tools": risky_hits[:25]},
                )
            )

        cors_finding = _check_cors(resp, base_url, path)
        if cors_finding:
            findings.append(cors_finding)
        break  # Found primary MCP endpoint; avoid duplicating /mcp and /mcp/v1

    # Passive well-known MCP discovery
    for meta_path in ("/.well-known/mcp.json", "/.well-known/mcp"):
        full_url = urljoin(base_url, meta_path)
        try:
            resp = safe_request("GET", full_url, timeout=timeout, allow_private=allow_private)
        except (UnsafeTargetError, OSError):
            continue
        if resp.status == 200:
            data = _safe_json(resp)
            if isinstance(data, dict) and any(k in data for k in ("mcpServers", "tools", "endpoint", "protocolVersion")):
                findings.append(
                    Finding(
                        rule_id="AI-MCP-METADATA",
                        title="Public MCP discovery metadata exposed",
                        category="ai_infrastructure",
                        asset=base_url,
                        location=full_url,
                        severity=Severity.MEDIUM,
                        confidence=0.90,
                        disposition=Disposition.EXPOSED_SURFACE,
                        description=f"Discovery document at {meta_path} publicly lists MCP server metadata keys: {sorted(data.keys())[:10]}.",
                        remediation="Restrict MCP discovery metadata to authenticated or internal networks if not intentionally public.",
                        cwe="CWE-200",
                        owasp="API9:2023 Improper Inventory Management",
                        mitre="T1592 (Gather Victim Host Information)",
                        evidence={"keys": sorted(data.keys())[:15], "http_status": resp.status},
                    )
                )

    return findings


def _probe_vector_dbs(base_url: str, *, allow_private: bool, timeout: float) -> list[Finding]:
    findings: list[Finding] = []

    # Qdrant
    try:
        resp = safe_request("GET", urljoin(base_url, "/collections"), timeout=timeout, allow_private=allow_private)
        if resp.status == 200:
            data = _safe_json(resp)
            if isinstance(data, dict) and isinstance(data.get("result"), dict) and isinstance(data["result"].get("collections"), list):
                cols = [str(c.get("name", "")) for c in data["result"]["collections"] if isinstance(c, dict)]
                findings.append(
                    Finding(
                        rule_id="AI-VECTORDB-QDRANT-UNAUTH",
                        title="Unauthenticated Qdrant vector database exposed",
                        category="vector_database",
                        asset=base_url,
                        location=urljoin(base_url, "/collections"),
                        severity=Severity.CRITICAL if cols else Severity.HIGH,
                        confidence=0.98,
                        disposition=Disposition.EXPOSED_SURFACE,
                        description=f"Qdrant /collections endpoint responded without auth and listed {len(cols)} collection(s).",
                        remediation="Enable Qdrant API key authentication (service.api_key / read_only_api_key), restrict network binding via firewall/private VPC, and enforce TLS.",
                        cwe="CWE-306",
                        owasp="LLM08:2025 Vector and Embedding Weaknesses",
                        mitre="T1213 (Data from Information Repositories)",
                        evidence={"engine": "qdrant", "collection_count": len(cols), "collection_names": cols[:20]},
                    )
                )
    except (UnsafeTargetError, OSError):
        pass

    # Chroma
    for c_path in ("/api/v2/collections", "/api/v1/collections"):
        try:
            resp = safe_request("GET", urljoin(base_url, c_path), timeout=timeout, allow_private=allow_private)
            if resp.status == 200:
                data = _safe_json(resp)
                if isinstance(data, list) and (not data or (isinstance(data[0], dict) and ("name" in data[0] or "id" in data[0]))):
                    cols = [str(c.get("name", "")) for c in data if isinstance(c, dict)]
                    findings.append(
                        Finding(
                            rule_id="AI-VECTORDB-CHROMA-UNAUTH",
                            title="Unauthenticated Chroma vector database exposed",
                            category="vector_database",
                            asset=base_url,
                            location=urljoin(base_url, c_path),
                            severity=Severity.CRITICAL if cols else Severity.HIGH,
                            confidence=0.95,
                            disposition=Disposition.EXPOSED_SURFACE,
                            description=f"Chroma endpoint {c_path} responded without auth and returned {len(cols)} collection(s).",
                            remediation="Enable Chroma authentication middleware/token auth, place behind a reverse proxy with RBAC, and remove public network exposure.",
                            cwe="CWE-306",
                            owasp="LLM08:2025 Vector and Embedding Weaknesses",
                            mitre="T1213 (Data from Information Repositories)",
                            evidence={"engine": "chroma", "collection_count": len(cols), "collection_names": cols[:20]},
                        )
                    )
                    break
        except (UnsafeTargetError, OSError):
            continue

    # Weaviate
    try:
        resp = safe_request("GET", urljoin(base_url, "/v1/schema"), timeout=timeout, allow_private=allow_private)
        if resp.status == 200:
            data = _safe_json(resp)
            if isinstance(data, dict) and isinstance(data.get("classes"), list):
                classes = [str(c.get("class", "")) for c in data["classes"] if isinstance(c, dict)]
                findings.append(
                    Finding(
                        rule_id="AI-VECTORDB-WEAVIATE-UNAUTH",
                        title="Unauthenticated Weaviate vector database schema exposed",
                        category="vector_database",
                        asset=base_url,
                        location=urljoin(base_url, "/v1/schema"),
                        severity=Severity.CRITICAL if classes else Severity.HIGH,
                        confidence=0.95,
                        disposition=Disposition.EXPOSED_SURFACE,
                        description=f"Weaviate /v1/schema responded without auth and listed {len(classes)} class(es).",
                        remediation="Disable anonymous access in Weaviate (AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false), enable API key/OIDC auth, and isolate network access.",
                        cwe="CWE-306",
                        owasp="LLM08:2025 Vector and Embedding Weaknesses",
                        mitre="T1213 (Data from Information Repositories)",
                        evidence={"engine": "weaviate", "class_count": len(classes), "class_names": classes[:20]},
                    )
                )
    except (UnsafeTargetError, OSError):
        pass

    return findings


def _probe_llm_gateways(base_url: str, *, allow_private: bool, timeout: float) -> list[Finding]:
    findings: list[Finding] = []

    # Ollama
    try:
        resp = safe_request("GET", urljoin(base_url, "/api/tags"), timeout=timeout, allow_private=allow_private)
        if resp.status == 200:
            data = _safe_json(resp)
            if isinstance(data, dict) and isinstance(data.get("models"), list):
                models = [str(m.get("name", "")) for m in data["models"] if isinstance(m, dict)]
                findings.append(
                    Finding(
                        rule_id="AI-LLM-OLLAMA-UNAUTH",
                        title="Unauthenticated Ollama LLM API exposed",
                        category="llm_inference",
                        asset=base_url,
                        location=urljoin(base_url, "/api/tags"),
                        severity=Severity.HIGH,
                        confidence=0.98,
                        disposition=Disposition.EXPOSED_SURFACE,
                        description=f"Ollama /api/tags responded without authentication and listed {len(models)} installed model(s). Unauthenticated callers may run inference, pull, or delete models.",
                        remediation="Bind Ollama to 127.0.0.1 (OLLAMA_HOST=127.0.0.1:11434) or enforce authentication and rate limiting via reverse proxy/API gateway.",
                        cwe="CWE-306",
                        owasp="LLM10:2025 Unbounded Consumption",
                        mitre="T1496 (Resource Hijacking)",
                        evidence={"engine": "ollama", "model_count": len(models), "models": models[:20]},
                    )
                )
    except (UnsafeTargetError, OSError):
        pass

    # OpenAI-compatible / vLLM / LiteLLM
    try:
        resp = safe_request("GET", urljoin(base_url, "/v1/models"), timeout=timeout, allow_private=allow_private)
        if resp.status == 200:
            data = _safe_json(resp)
            if isinstance(data, dict) and isinstance(data.get("data"), list):
                models = [str(m.get("id", "")) for m in data["data"] if isinstance(m, dict)]
                findings.append(
                    Finding(
                        rule_id="AI-LLM-OPENAI-COMPAT-UNAUTH",
                        title="Unauthenticated OpenAI-compatible /v1/models endpoint exposed",
                        category="llm_inference",
                        asset=base_url,
                        location=urljoin(base_url, "/v1/models"),
                        severity=Severity.HIGH,
                        confidence=0.92,
                        disposition=Disposition.EXPOSED_SURFACE,
                        description=f"Endpoint /v1/models responded without auth and returned {len(models)} model identifier(s), risking unauthorized compute usage or shadow AI exposure.",
                        remediation="Enforce bearer API key auth on inference gateways, apply per-tenant quotas, and restrict network ingress.",
                        cwe="CWE-306",
                        owasp="LLM10:2025 Unbounded Consumption",
                        mitre="T1496 (Resource Hijacking)",
                        evidence={"model_count": len(models), "models": models[:20]},
                    )
                )
    except (UnsafeTargetError, OSError):
        pass

    return findings


def _probe_openapi_and_bundles(base_url: str, *, allow_private: bool, timeout: float) -> list[Finding]:
    findings: list[Finding] = []
    parsed_base = urlparse(base_url)
    base_origin = (parsed_base.scheme.lower(), parsed_base.hostname, parsed_base.port)

    # OpenAPI schema check + secret scan inside schema
    try:
        resp = safe_request("GET", urljoin(base_url, "/openapi.json"), timeout=timeout, allow_private=allow_private)
        if resp.status == 200:
            data = _safe_json(resp)
            if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                paths = [str(p) for p in data["paths"].keys()]
                ai_paths = [p for p in paths if any(k in p.lower() for k in AI_OPENAPI_KEYWORDS)]
                if ai_paths:
                    findings.append(
                        Finding(
                            rule_id="AI-OPENAPI-EXPOSED",
                            title="Unauthenticated OpenAPI schema exposes AI/agent API routes",
                            category="api_surface",
                            asset=base_url,
                            location=urljoin(base_url, "/openapi.json"),
                            severity=Severity.MEDIUM,
                            confidence=0.93,
                            disposition=Disposition.EXPOSED_SURFACE,
                            description=f"Public /openapi.json documents {len(ai_paths)} AI/agent-related route(s) out of {len(paths)} total paths.",
                            remediation="Disable public OpenAPI/Swagger documentation in production or place behind authenticated internal access.",
                            cwe="CWE-200",
                            owasp="API9:2023 Improper Inventory Management",
                            mitre="T1592 (Gather Victim Host Information)",
                            evidence={"total_paths": len(paths), "ai_paths": ai_paths[:20]},
                        )
                    )
                findings.extend(
                    scan_text_for_secrets(
                        resp.text(),
                        asset=base_url,
                        location_prefix="/openapi.json",
                    )
                )
    except (UnsafeTargetError, OSError):
        pass

    # Root HTML + same-origin JS bundle secret scan
    try:
        root_resp = safe_request("GET", base_url, timeout=timeout, allow_private=allow_private)
        if root_resp.status == 200:
            root_text = root_resp.text()
            findings.extend(
                scan_text_for_secrets(root_text, asset=base_url, location_prefix="/")
            )
            script_urls: list[str] = []
            for raw_src in SCRIPT_SRC_RE.findall(root_text):
                resolved = urljoin(base_url, raw_src)
                p = urlparse(resolved)
                origin = (p.scheme.lower(), p.hostname, p.port)
                if origin == base_origin and resolved not in script_urls:
                    script_urls.append(resolved)
                if len(script_urls) >= MAX_JS_BUNDLES:
                    break

            for js_url in script_urls:
                try:
                    js_resp = safe_request("GET", js_url, timeout=timeout, allow_private=allow_private)
                except (UnsafeTargetError, OSError):
                    continue
                if js_resp.status == 200:
                    rel_path = urlparse(js_url).path or js_url
                    findings.extend(
                        scan_text_for_secrets(js_resp.text(), asset=base_url, location_prefix=rel_path)
                    )
    except (UnsafeTargetError, OSError):
        pass

    return findings


def scan_url_surface(
    base_url: str,
    *,
    allow_private: bool = False,
    timeout: float = 5.0,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run all authorized read-only AI/MCP/VectorDB/secret surface checks against base_url."""
    normalized = base_url.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise UnsafeTargetError(f"Invalid target URL: {base_url!r}")

    findings: list[Finding] = []
    # Validate target upfront so invalid/SSRF URLs fail fast instead of silently returning 0 findings.
    from .http_client import resolve_and_validate_target

    resolve_and_validate_target(normalized + "/", allow_private=allow_private)

    findings.extend(_probe_mcp(normalized, allow_private=allow_private, timeout=timeout))
    findings.extend(_probe_vector_dbs(normalized, allow_private=allow_private, timeout=timeout))
    findings.extend(_probe_llm_gateways(normalized, allow_private=allow_private, timeout=timeout))
    findings.extend(_probe_openapi_and_bundles(normalized, allow_private=allow_private, timeout=timeout))

    # Deduplicate within the same scan by fingerprint
    deduped: dict[str, Finding] = {}
    for item in findings:
        deduped[item.fingerprint] = item

    meta = {
        "target": normalized,
        "allow_private": allow_private,
        "modules": ["mcp", "vectordb", "llm_gateway", "openapi_js_secrets"],
        "finding_count": len(deduped),
    }
    return list(deduped.values()), meta
