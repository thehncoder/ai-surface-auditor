"""Client-ready deliverable generators: CISO MD/HTML, Responsible Disclosure MD, JSON, SARIF 2.1.0."""

from __future__ import annotations

from collections import Counter
import html
import json
from typing import Any

from .models import (
    Disposition,
    Finding,
    SEVERITY_WEIGHT,
    Severity,
    TriageStatus,
    utc_now_iso,
)

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#ca8a04",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#64748b",
}

SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def compute_risk_summary(findings: list[Finding]) -> dict[str, Any]:
    counts = Counter(f.severity.value for f in findings)
    disp_counts = Counter(f.disposition.value for f in findings)
    actionable = [
        f
        for f in findings
        if f.status not in {TriageStatus.FALSE_POSITIVE, TriageStatus.REMEDIATED}
        and f.disposition != Disposition.LIKELY_PLACEHOLDER
    ]
    raw_score = sum(SEVERITY_WEIGHT[f.severity] * max(0.3, f.confidence) for f in actionable)
    risk_score = round(min(100.0, raw_score * 2.5), 1)
    if risk_score >= 75:
        rating = "CRITICAL"
    elif risk_score >= 50:
        rating = "HIGH"
    elif risk_score >= 25:
        rating = "MEDIUM"
    elif risk_score > 0:
        rating = "LOW"
    else:
        rating = "MINIMAL"

    return {
        "total_findings": len(findings),
        "actionable_findings": len(actionable),
        "placeholder_suppressed": disp_counts.get(Disposition.LIKELY_PLACEHOLDER.value, 0),
        "risk_score": risk_score,
        "risk_rating": rating,
        "by_severity": {s.value: counts.get(s.value, 0) for s in Severity},
        "by_disposition": dict(sorted(disp_counts.items())),
    }


def _business_impact_note(f: Finding) -> str:
    if f.rule_id == "AI-MCP-RISKY-TOOLS":
        return "Unauthenticated agentic tools can be abused for remote code execution, data exfiltration, or lateral movement."
    if f.rule_id == "AI-MCP-UNAUTH":
        return "Exposed MCP servers allow unauthorized callers to discover and invoke internal AI workflows."
    if f.category == "vector_database":
        return "Unauthenticated vector databases risk leakage or poisoning of proprietary RAG knowledge bases and customer embeddings."
    if f.category == "llm_inference":
        return "Exposed model endpoints enable unauthorized compute consumption (cost spike/DoS) and shadow AI data exposure."
    if f.rule_id == "SURF-CORS-WILDCARD-CREDS":
        return "Overly permissive CORS configuration enables untrusted origins to interact with AI endpoints across origins, increasing data exposure risk."
    if f.category == "credential_exposure":
        if f.disposition == Disposition.LIKELY_PLACEHOLDER:
            return "Low business impact (heuristic indicates placeholder/test artifact); retain only as hygiene guidance."
        return "Leaked AI or cloud credentials risk unauthorized API spend, model/data access, and downstream supply-chain compromise."
    return "Public technical metadata reduces attacker reconnaissance cost and expands the targetable AI attack surface."


def render_ciso_markdown(
    findings: list[Finding],
    *,
    scope_label: str,
    rule_metrics: list[dict[str, Any]] | None = None,
) -> str:
    summary = compute_risk_summary(findings)
    generated = utc_now_iso()
    actionable = [
        f
        for f in findings
        if f.status not in {TriageStatus.FALSE_POSITIVE, TriageStatus.REMEDIATED}
        and f.disposition != Disposition.LIKELY_PLACEHOLDER
    ]
    suppressed = [f for f in findings if f.disposition == Disposition.LIKELY_PLACEHOLDER]

    lines = [
        f"# Executive Security Impact Summary — {scope_label}",
        "",
        f"- **Generated (UTC):** `{generated}`",
        f"- **Risk Score:** **{summary['risk_score']} / 100 ({summary['risk_rating']})**",
        f"- **Total Signals:** {summary['total_findings']} | **Actionable:** {summary['actionable_findings']} | **Likely Placeholders Suppressed:** {summary['placeholder_suppressed']}",
        f"- **Severity Breakdown:** CRITICAL `{summary['by_severity']['CRITICAL']}` · HIGH `{summary['by_severity']['HIGH']}` · MEDIUM `{summary['by_severity']['MEDIUM']}` · LOW `{summary['by_severity']['LOW']}` · INFO `{summary['by_severity']['INFO']}`",
        "",
        "## Prioritized Findings (Business Impact View)",
        "",
    ]

    if not actionable:
        lines.append("No actionable AI attack surface or high-confidence credential exposures were identified.")
    else:
        lines.extend(
            [
                "| Severity | Finding | Asset / Location | Disposition | Business Impact |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in actionable[:15]:
            loc = f"`{f.location}`"
            lines.append(
                f"| **{f.severity.value}** | {f.title} | {loc} | `{f.disposition.value}` ({f.confidence:.2f}) | {_business_impact_note(f)} |"
            )

    lines.extend(["", "## Immediate Remediation Priorities", ""])
    if actionable:
        for idx, f in enumerate(actionable[:5], start=1):
            lines.append(f"{idx}. **[{f.severity.value}] {f.title}** (`{f.rule_id}`) — {f.remediation}")
    else:
        lines.append("Maintain periodic monitoring and secret-scanning gates in CI/CD.")

    if suppressed:
        lines.extend(
            [
                "",
                "## Noise Reduction: Likely Placeholders De-Prioritized",
                "",
                f"{len(suppressed)} credential-like match(es) were classified as `LIKELY_PLACEHOLDER` based on entropy, pattern, and context heuristics (all values redacted):",
                "",
            ]
        )
        for f in suppressed[:10]:
            ev = f.evidence
            lines.append(
                f"- `{f.location}` (`{ev.get('masked_secret', '****')}`): {', '.join(ev.get('classification_reasons', []))}"
            )

    if rule_metrics:
        lines.extend(
            [
                "",
                "## Detection Quality & Analyst Feedback Loop",
                "",
                "| Rule ID | Total | True Pos | False Pos | Det. Gaps | Precision |",
                "| :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for m in rule_metrics:
            prec = f"{m['precision']:.0%}" if m["precision"] is not None else "n/a"
            lines.append(
                f"| `{m['rule_id']}` | {m['total']} | {m['true_positives']} | {m['false_positives']} | {m['detection_gaps']} | {prec} |"
            )

    lines.extend(
        [
            "",
            "---",
            "*Note: All credential values are masked and SHA-256 prefixed prior to storage and reporting. This assessment used authorized, read-only checks only.*",
            "",
        ]
    )
    return "\n".join(lines)


def render_ciso_html(
    findings: list[Finding],
    *,
    scope_label: str,
    rule_metrics: list[dict[str, Any]] | None = None,
) -> str:
    """Render a standalone, offline, XSS-safe HTML executive summary."""
    summary = compute_risk_summary(findings)
    generated = utc_now_iso()
    esc = lambda v: html.escape(str(v), quote=True)

    rows_html: list[str] = []
    for f in findings:
        color = SEVERITY_COLORS[f.severity]
        ev = f.evidence
        detail_parts = []
        if "masked_secret" in ev:
            detail_parts.append(f"Masked: <code>{esc(ev['masked_secret'])}</code>")
        if "classification_reasons" in ev:
            detail_parts.append(f"Reasons: {esc(', '.join(ev['classification_reasons']))}")
        if "tool_names" in ev and ev["tool_names"]:
            detail_parts.append(f"Tools: <code>{esc(', '.join(ev['tool_names']))}</code>")
        if "collection_names" in ev:
            detail_parts.append(f"Collections: {esc(len(ev['collection_names']))}")
        if "models" in ev and ev["models"]:
            detail_parts.append(f"Models: <code>{esc(', '.join(ev['models'][:5]))}</code>")
        detail_html = "<br>".join(detail_parts) if detail_parts else esc(f.remediation)

        rows_html.append(
            f"""
            <tr>
              <td><span class="badge" style="background:{color}">{esc(f.severity.value)}</span></td>
              <td><strong>{esc(f.title)}</strong><div class="sub">{esc(f.rule_id)} · {esc(f.cwe)} · {esc(f.owasp)}</div></td>
              <td><code>{esc(f.location)}</code></td>
              <td><span class="pill">{esc(f.disposition.value)}</span><div class="sub">conf {esc(f.confidence)} · {esc(f.status.value)}</div></td>
              <td class="detail">{detail_html}</td>
            </tr>"""
        )

    metrics_block = ""
    if rule_metrics:
        m_rows = []
        for m in rule_metrics:
            prec = f"{m['precision']:.0%}" if m["precision"] is not None else "n/a"
            m_rows.append(
                f"<tr><td><code>{esc(m['rule_id'])}</code></td><td>{m['total']}</td>"
                f"<td>{m['true_positives']}</td><td>{m['false_positives']}</td>"
                f"<td>{m['detection_gaps']}</td><td>{esc(prec)}</td></tr>"
            )
        metrics_block = f"""
        <section>
          <h2>Detection Quality &amp; Feedback Loop</h2>
          <table>
            <thead><tr><th>Rule</th><th>Total</th><th>TP</th><th>FP</th><th>Gaps</th><th>Precision</th></tr></thead>
            <tbody>{''.join(m_rows)}</tbody>
          </table>
        </section>"""

    rating_color = SEVERITY_COLORS.get(
        Severity[summary["risk_rating"]] if summary["risk_rating"] in Severity.__members__ else Severity.INFO,
        "#64748b",
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AI Surface Audit — {esc(scope_label)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:24px; line-height:1.45; }}
    .container {{ max-width:1180px; margin:0 auto; }}
    header {{ display:flex; justify-content:space-between; align-items:flex-end; border-bottom:1px solid #334155; padding-bottom:16px; margin-bottom:20px; gap:16px; flex-wrap:wrap; }}
    h1 {{ margin:0; font-size:1.5rem; color:#f8fafc; }}
    h2 {{ font-size:1.1rem; color:#f8fafc; margin:28px 0 10px; }}
    .meta {{ color:#94a3b8; font-size:0.85rem; }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:12px; margin-bottom:24px; }}
    .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:14px 16px; }}
    .card .label {{ font-size:0.78rem; color:#94a3b8; text-transform:uppercase; letter-spacing:0.04em; }}
    .card .value {{ font-size:1.6rem; font-weight:700; margin-top:4px; }}
    table {{ width:100%; border-collapse:collapse; background:#1e293b; border:1px solid #334155; border-radius:10px; overflow:hidden; font-size:0.88rem; }}
    th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #334155; vertical-align:top; }}
    th {{ background:#0b1220; color:#cbd5e1; font-size:0.78rem; text-transform:uppercase; letter-spacing:0.04em; }}
    tr:last-child td {{ border-bottom:none; }}
    code {{ background:#0f172a; padding:2px 5px; border-radius:4px; font-size:0.82rem; color:#cbd5e1; word-break:break-all; }}
    .badge {{ display:inline-block; color:#fff; font-weight:700; font-size:0.72rem; padding:3px 8px; border-radius:999px; letter-spacing:0.03em; }}
    .pill {{ display:inline-block; background:#334155; color:#f1f5f9; font-size:0.74rem; padding:2px 7px; border-radius:6px; }}
    .sub {{ color:#94a3b8; font-size:0.76rem; margin-top:3px; }}
    .detail {{ font-size:0.82rem; color:#cbd5e1; }}
    footer {{ margin-top:28px; color:#64748b; font-size:0.78rem; border-top:1px solid #334155; padding-top:12px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>AI Attack Surface &amp; Exposure Summary</h1>
        <div class="meta">Scope: {esc(scope_label)} · Generated: {esc(generated)}</div>
      </div>
      <div class="badge" style="background:{rating_color}; font-size:0.85rem; padding:6px 14px;">RISK: {esc(summary['risk_rating'])} ({esc(summary['risk_score'])}/100)</div>
    </header>
    <div class="cards">
      <div class="card"><div class="label">Total Signals</div><div class="value">{summary['total_findings']}</div></div>
      <div class="card"><div class="label">Actionable</div><div class="value" style="color:#fb923c">{summary['actionable_findings']}</div></div>
      <div class="card"><div class="label">Critical</div><div class="value" style="color:#f87171">{summary['by_severity']['CRITICAL']}</div></div>
      <div class="card"><div class="label">High</div><div class="value" style="color:#fb923c">{summary['by_severity']['HIGH']}</div></div>
      <div class="card"><div class="label">Placeholders Suppressed</div><div class="value" style="color:#94a3b8">{summary['placeholder_suppressed']}</div></div>
    </div>
    <section>
      <h2>Findings Inventory (Secrets Redacted)</h2>
      <table>
        <thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Disposition</th><th>Evidence / Notes</th></tr></thead>
        <tbody>{''.join(rows_html) if rows_html else '<tr><td colspan="5">No findings recorded.</td></tr>'}</tbody>
      </table>
    </section>
    {metrics_block}
    <footer>Authorized read-only assessment generated by ai-surface-auditor. All credential values are masked and SHA-256 prefixed; no raw secrets are stored or rendered.</footer>
  </div>
</body>
</html>
"""


def render_disclosure_markdown(findings: list[Finding], *, scope_label: str) -> str:
    """Generate a responsible disclosure report focusing on real/actionable findings."""
    actionable = [
        f
        for f in findings
        if f.status not in {TriageStatus.FALSE_POSITIVE, TriageStatus.REMEDIATED}
        and f.disposition != Disposition.LIKELY_PLACEHOLDER
        and f.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}
    ]
    generated = utc_now_iso()

    lines = [
        f"# Responsible Disclosure Report — {scope_label}",
        "",
        f"**Date (UTC):** {generated}  ",
        "**Assessment Type:** Non-destructive, read-only authorization/exposure check  ",
        "**Data Handling:** No customer records or payload contents were exfiltrated. All tokens/credentials are redacted.",
        "",
        "## Summary",
        "",
        f"During an authorized security review of `{scope_label}`, **{len(actionable)} actionable issue(s)** requiring remediation were identified.",
        "",
    ]

    if not actionable:
        lines.append("No reportable Medium/High/Critical exposures remain open.")
        return "\n".join(lines) + "\n"

    for idx, f in enumerate(actionable, start=1):
        lines.extend(
            [
                f"## {idx}. [{f.severity.value}] {f.title}",
                "",
                f"- **Rule ID:** `{f.rule_id}`",
                f"- **Fingerprint:** `{f.fingerprint}`",
                f"- **Affected Asset / Location:** `{f.location}`",
                f"- **Disposition / Confidence:** `{f.disposition.value}` ({f.confidence:.2f})",
                f"- **Mappings:** {f.cwe or 'n/a'} | {f.owasp or 'n/a'} | {f.mitre or 'n/a'}",
                "",
                "### Technical Description",
                "",
                f.description,
                "",
                "### Safe Verification Evidence (Redacted)",
                "",
                "```json",
                json.dumps(f.evidence, indent=2, sort_keys=True),
                "```",
                "",
                "### Business / Security Impact",
                "",
                _business_impact_note(f),
                "",
                "### Recommended Remediation",
                "",
                f.remediation,
                "",
            ]
        )

    lines.extend(
        [
            "## Disclosure & Safe Harbor Notes",
            "",
            "- Please acknowledge receipt and confirm target remediation timelines.",
            "- Testing was strictly limited to non-destructive metadata/schema checks and passive credential pattern analysis.",
            "- No discovered credentials were used for unauthorized access or state-modifying actions.",
            "",
        ]
    )
    return "\n".join(lines)


def render_sarif(findings: list[Finding]) -> dict[str, Any]:
    """Export findings as SARIF 2.1.0 for GitHub Code Scanning / SIEM ingestion."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "cwe": f.cwe,
                    "owasp": f.owasp,
                    "mitre": f.mitre,
                    "category": f.category,
                },
            }

        uri = f.location
        region: dict[str, Any] = {}
        if ":" in f.location and not f.location.startswith(("http://", "https://")):
            maybe_path, maybe_line = f.location.rsplit(":", 1)
            if maybe_line.isdigit():
                uri = maybe_path
                region["startLine"] = int(maybe_line)

        phys: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if region:
            phys["region"] = region

        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVELS[f.severity],
                "message": {"text": f"{f.title} [{f.disposition.value}] — {f.description}"},
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                "locations": [{"physicalLocation": phys}],
                "properties": {
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "disposition": f.disposition.value,
                    "status": f.status.value,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-surface-auditor",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/thehncoder/ai-surface-auditor",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
