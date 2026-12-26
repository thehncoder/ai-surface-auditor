# ai-surface-auditor

An authorized, zero-dependency Python security assessment toolkit for discovering exposed AI infrastructure (MCP servers, vector databases, LLM gateways), validating leaked AI/cloud credentials (real risk vs. placeholder/example values), tracking analyst triage feedback (false-positive metrics), and generating client-ready deliverables (CISO executive summaries, responsible disclosure reports, and SARIF 2.1.0).

Built with **pure Python 3.11+ standard library** at runtime to minimize supply-chain exposure.

---

## Capabilities

1. **AI & MCP Attack Surface Discovery (`scan-url`)**
   - **MCP Servers (Model Context Protocol):** Sends safe read-only JSON-RPC 2.0 `initialize` and `tools/list` probes to `/mcp` and `/mcp/v1` (supports plain JSON and SSE `data:` responses), checks `/.well-known/mcp.json`, and flags risky unauthenticated tool capabilities (`shell_or_command_exec`, `filesystem_access`, `database_query`, `network_fetch_or_ssrf`, `credential_or_secret_access`) mapped to CWE, OWASP LLM Top 10 (2025), and MITRE ATT&CK/ATLAS.
   - **Vector Databases:** Checks unauthenticated Qdrant (`/collections`), Chroma (`/api/v1|v2/collections`), and Weaviate (`/v1/schema`) endpoints — reads metadata names/counts only, never records or embeddings.
   - **LLM Inference Gateways:** Detects unauthenticated Ollama (`/api/tags`) and OpenAI-compatible/vLLM (`/v1/models`) endpoints.
   - **API Surface & Bundle Leaks:** Flags exposed AI/agent routes in `/openapi.json`, wildcard CORS with credentials enabled, and scans root HTML + up to 5 same-origin JS bundles for exposed secrets.

2. **Credential Exposure Validator: Real Risk vs. Placeholder (`scan-secrets`)**
   - Detects OpenAI (`sk-proj-`, `sk-svcacct-`, legacy `sk-`), Anthropic (`sk-ant-`), Google/Gemini (`AIza`), HuggingFace (`hf_`), Groq (`gsk_`), Pinecone (`pcsk_`), LangSmith (`lsv2_`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Slack, Stripe (live vs. test), and database URIs with inline passwords.
   - Scores every match with **Shannon entropy**, character diversity, repeated-run and sequential keyboard/numeric detection, path context (`docs/`, `README`, `tests/`, `.example`), comment detection, and placeholder keyword checks.
   - Outputs explainable dispositions (`HIGH_CONFIDENCE_REAL`, `NEEDS_VERIFICATION`, `LIKELY_PLACEHOLDER`) with explicit evidence reasons so analysts can defend findings on live calls.
   - Optional opt-in `--verify-live` (OFF by default, requires `--authorized`) performs read-only metadata checks against OpenAI, Anthropic, HuggingFace, GitHub, and Slack without redirecting or printing raw tokens.
   - **Strict Redaction:** Raw secrets are never printed, never persisted to SQLite, and never written to Markdown/HTML/JSON/SARIF outputs. Only masked values (`sk-pro...9f2a`) and SHA-256 prefixes are stored.

3. **SQLite Persistence, Triage Feedback Loop & Scan Diffing (`triage`, `metrics`, `diff`)**
   - Deduplicates findings by deterministic fingerprint while **preserving analyst triage status across re-scans**.
   - Supports `open`, `true_positive`, `false_positive`, `accepted_risk`, `remediated`, and `detection_gap` dispositions with full audit history (`triage_events`).
   - Computes per-rule precision and false-positive rates (`ai-audit metrics`) to feed noisy rules back into detection engineering.
   - Diffs any two scans (`ai-audit diff <base> <target>`) into `new`, `resolved`, and `persistent` exposures.

4. **Client-Ready Deliverable Generation (`report`)**
   - `ciso_summary.md` & standalone offline `ciso_summary.html` (CSP-locked, XSS-escaped, zero external assets/CDNs).
   - `disclosure_report.md` (responsible disclosure report excluding `LIKELY_PLACEHOLDER` noise, with redacted evidence and safe-harbor notes).
   - `findings.sarif.json` (SARIF 2.1.0 for GitHub Code Scanning / SIEM ingestion) and `findings.json`.

---

## Architecture

```text
  Authorized URL / Local Lab             Local Repo / Files / JS Bundles
              |                                        |
              v                                        v
  http_client.py (SSRF-guarded)              secret_validator.py
  - scheme allowlist (http/https)            - regex + entropy + context
  - pinned IP (anti-DNS-rebinding)           - real vs placeholder triage
  - IMDS hard-block, redirect check          - strict redaction
              |                                        |
              v                                        |
      surface_scanner.py ------------------------------+
      - MCP JSON-RPC 2.0 + risky tools
      - Qdrant / Chroma / Weaviate
      - Ollama / OpenAI-compat / OpenAPI / CORS
              |
              v
      store.py (SQLite) <---> triage / metrics / diff (feedback loop)
              |
              v
      reporting.py -> CISO MD/HTML | Responsible Disclosure MD | SARIF 2.1.0 | JSON
```

---

## Quick Start

```bash
# Install editable (dev includes pytest; zero runtime dependencies)
pip install -e ".[dev]"

# Run full automated test suite
pytest -v

# Run end-to-end verification against the built-in LOCAL synthetic lab (127.0.0.1)
ai-audit demo --db data/demo.db --out-dir out/demo
```

### Common Commands

```bash
# Authorized active scan of an external target
ai-audit scan-url https://target.example.com --authorized --db data/findings.db

# Authorized internal/staging lab scan (permits RFC1918/loopback; IMDS remains hard-blocked)
ai-audit scan-url http://127.0.0.1:8080 --authorized --allow-private --db data/findings.db

# Offline credential exposure scan of a repository
ai-audit scan-secrets ./path/to/repo --db data/findings.db

# List persisted scans & findings
ai-audit list --scans --db data/findings.db
ai-audit list --open-only --db data/findings.db

# Analyst triage feedback loop (accepts unique fingerprint prefix)
ai-audit triage <fingerprint-prefix> true_positive --analyst harshit --note "Confirmed unauth MCP tool."
ai-audit triage <fingerprint-prefix> false_positive --analyst harshit --note "Docs placeholder."
ai-audit metrics --db data/findings.db

# Compare two scans
ai-audit diff <base_scan_id> <target_scan_id> --db data/findings.db

# Generate CISO MD/HTML, Responsible Disclosure MD, JSON, and SARIF 2.1.0
ai-audit report --db data/findings.db --out-dir out/client-trial --scope "Client Trial Footprint"
```

---

## Security & Safety Design

- **Explicit Authorization Gate:** `scan-url` and `--verify-live` abort unless `--authorized` is explicitly supplied.
- **SSRF Hardening:** `http_client.py` enforces `http`/`https` only, rejects embedded URL credentials, resolves and checks every IP against private/loopback/link-local/reserved ranges (unless `--allow-private`), **always hard-blocks cloud metadata IPs** (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, including IPv4-mapped IPv6), pins the socket to the validated IP (preserving TLS SNI and cert verification), blocks HTTPS → HTTP redirect downgrades, and caps response size (1 MiB) and redirect hops (3).
- **Local Verification Lab Transparency:** `ai-audit demo` runs strictly against an ephemeral `127.0.0.1` HTTP fixture (`lab.py`) whose synthetic tokens are generated deterministically at runtime so no secret-like literals exist in source control.
- **No Raw Secret Persistence:** Matched secrets are masked and SHA-256 prefixed immediately on detection before entering memory dumps, SQLite, or reports.
- **XSS-Safe HTML Reports:** All dynamic values are escaped with `html.escape(..., quote=True)` under a locked `Content-Security-Policy` meta header (`default-src 'none'; style-src 'unsafe-inline'`).

---

## Limitations & Roadmap

- Heuristic secret scoring reduces noise but cannot guarantee liveness offline; `--verify-live` covers OpenAI, Anthropic, HuggingFace, GitHub, and Slack only.
- Active surface probing checks default/well-known paths rather than performing full port/subdomain enumeration (pair with authorized asset discovery outputs).
- Future extensions: Milvus/LiteLLM/TGI deep probes, JSONL/CSV bulk asset ingestion, and git-commit history scanning.
