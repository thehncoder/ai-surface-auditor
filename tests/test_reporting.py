"""Tests for CISO MD/HTML (XSS escaping), Responsible Disclosure MD, and SARIF 2.1.0."""

from __future__ import annotations

from ai_surface_auditor.models import Disposition, Finding, Severity
from ai_surface_auditor.reporting import (
    render_ciso_html,
    render_ciso_markdown,
    render_disclosure_markdown,
    render_sarif,
)


def test_html_report_escapes_xss_payloads_and_sets_csp() -> None:
    xss_title = '<script>alert("xss")</script>'
    f = Finding(
        rule_id="AI-TEST-XSS",
        title=xss_title,
        category="ai_infrastructure",
        asset="http://example.local",
        location='http://example.local/"><img src=x onerror=alert(1)>',
        severity=Severity.HIGH,
        confidence=0.95,
        disposition=Disposition.EXPOSED_SURFACE,
        description="desc",
        remediation="remediate",
        cwe="CWE-306",
    )
    html_out = render_ciso_html([f], scope_label='<b>scope</b>')
    assert "Content-Security-Policy" in html_out
    assert "<script>alert(" not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "<img src=x onerror=" not in html_out
    assert "&lt;b&gt;scope&lt;/b&gt;" in html_out


def test_disclosure_report_suppresses_likely_placeholder_and_sarif_is_valid() -> None:
    real = Finding(
        rule_id="AI-MCP-UNAUTH",
        title="Unauthenticated MCP server",
        category="ai_infrastructure",
        asset="http://example.local",
        location="http://example.local/mcp",
        severity=Severity.CRITICAL,
        confidence=0.97,
        disposition=Disposition.EXPOSED_SURFACE,
        description="Exposed MCP endpoint.",
        remediation="Add OAuth 2.1.",
        cwe="CWE-306",
    )
    placeholder = Finding(
        rule_id="SEC-OPENAI-PROJECT",
        title="OpenAI key placeholder",
        category="credential_exposure",
        asset="repo",
        location="README.md:12",
        severity=Severity.INFO,
        confidence=0.15,
        disposition=Disposition.LIKELY_PLACEHOLDER,
        description="Placeholder value.",
        remediation="No rotation needed.",
        cwe="CWE-798",
        evidence={"masked_secret": "sk-pro...2222", "classification_reasons": ["placeholder_keyword_in_token"]},
    )

    md = render_ciso_markdown([real, placeholder], scope_label="Test Scope")
    assert "Likely Placeholders Suppressed:** 1" in md
    assert "Noise Reduction" in md

    disc = render_disclosure_markdown([real, placeholder], scope_label="Test Scope")
    assert "Unauthenticated MCP server" in disc
    assert "OpenAI key placeholder" not in disc

    sarif = render_sarif([real, placeholder])
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["region"]["startLine"] == 12
