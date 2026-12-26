"""End-to-end surface scanner tests against the local synthetic AI lab."""

from __future__ import annotations

import json

from ai_surface_auditor.lab import run_local_lab_server
from ai_surface_auditor.models import Disposition, Severity
from ai_surface_auditor.surface_scanner import scan_url_surface


def test_surface_scanner_detects_mcp_vectordb_ollama_cors_and_bundle_secrets() -> None:
    with run_local_lab_server() as (base_url, real_tok, placeholder_tok):
        findings, meta = scan_url_surface(base_url, allow_private=True, timeout=5.0)

    assert meta["finding_count"] == len(findings)
    rule_ids = {f.rule_id for f in findings}

    assert "AI-MCP-UNAUTH" in rule_ids
    assert "AI-MCP-RISKY-TOOLS" in rule_ids
    assert "AI-MCP-METADATA" in rule_ids
    assert "AI-VECTORDB-QDRANT-UNAUTH" in rule_ids
    assert "AI-LLM-OLLAMA-UNAUTH" in rule_ids
    assert "AI-OPENAPI-EXPOSED" in rule_ids
    assert "SURF-CORS-WILDCARD-CREDS" in rule_ids

    # Control endpoint (/v1/models returns 401) must NOT generate a false positive
    assert "AI-LLM-OPENAI-COMPAT-UNAUTH" not in rule_ids

    # Secret findings from /static/app.js must distinguish real vs placeholder & redact both
    sec_findings = [f for f in findings if f.rule_id == "SEC-OPENAI-PROJECT"]
    assert len(sec_findings) == 2
    dispositions = {f.disposition for f in sec_findings}
    assert Disposition.HIGH_CONFIDENCE_REAL in dispositions
    assert Disposition.LIKELY_PLACEHOLDER in dispositions

    # Check risky tool classification severity
    risky = next(f for f in findings if f.rule_id == "AI-MCP-RISKY-TOOLS")
    assert risky.severity == Severity.CRITICAL
    risk_labels = {item["risk"] for item in risky.evidence["risky_tools"]}
    assert "shell_or_command_exec" in risk_labels
    assert "filesystem_access" in risk_labels
    assert "database_query" in risk_labels

    # Guarantee zero raw secret leakage in any finding
    blob = json.dumps([f.to_dict() for f in findings])
    assert real_tok not in blob
    assert placeholder_tok not in blob
