"""Tests for SQLite persistence, triage preservation across rescans, FP metrics, and scan diff."""

from __future__ import annotations

from pathlib import Path

from ai_surface_auditor.models import Disposition, Finding, Severity, TriageStatus
from ai_surface_auditor.store import FindingsStore


def _make_finding(rule_id: str, loc: str, sev: Severity = Severity.HIGH) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Finding {rule_id}",
        category="ai_infrastructure",
        asset="http://lab.local",
        location=loc,
        severity=sev,
        confidence=0.9,
        disposition=Disposition.EXPOSED_SURFACE,
        description="Test finding",
        remediation="Fix it",
        cwe="CWE-306",
    )


def test_triage_persists_across_rescan_and_metrics_compute(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    f1 = _make_finding("RULE-A", "/mcp")
    f2 = _make_finding("RULE-A", "/mcp2")
    f3 = _make_finding("RULE-B", "/collections")

    with FindingsStore(db) as store:
        s1 = store.record_scan(
            scan_type="url_surface",
            target="http://lab.local",
            findings=[f1, f2, f3],
            authorized=True,
            allow_private=True,
        )
        store.record_triage(
            fingerprint=f1.fingerprint,
            new_status=TriageStatus.TRUE_POSITIVE,
            analyst="harshit",
            note="Verified unauthenticated.",
        )
        store.record_triage(
            fingerprint=f2.fingerprint,
            new_status=TriageStatus.FALSE_POSITIVE,
            analyst="harshit",
            note="Mock endpoint.",
        )

        # Rescan with f1, f2 still present, f3 resolved, and new f4 introduced
        f4 = _make_finding("RULE-C", "/api/tags")
        s2 = store.record_scan(
            scan_type="url_surface",
            target="http://lab.local",
            findings=[f1, f2, f4],
            authorized=True,
            allow_private=True,
        )

        # Ensure triage decision was preserved across rescan
        items = {f.fingerprint: f for f in store.list_findings()}
        assert items[f1.fingerprint].status == TriageStatus.TRUE_POSITIVE
        assert items[f2.fingerprint].status == TriageStatus.FALSE_POSITIVE

        metrics = {m["rule_id"]: m for m in store.compute_rule_metrics()}
        assert metrics["RULE-A"]["true_positives"] == 1
        assert metrics["RULE-A"]["false_positives"] == 1
        assert metrics["RULE-A"]["precision"] == 0.5
        assert metrics["RULE-A"]["false_positive_rate"] == 0.5

        diff = store.diff_scans(s1.scan_id, s2.scan_id)
        assert [f.fingerprint for f in diff["new"]] == [f4.fingerprint]
        assert [f.fingerprint for f in diff["resolved"]] == [f3.fingerprint]
        assert len(diff["persistent"]) == 2

        events = store.list_triage_events(f1.fingerprint)
        assert len(events) == 1
        assert events[0]["analyst"] == "harshit"
