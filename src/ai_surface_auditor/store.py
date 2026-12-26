"""SQLite persistence layer for scans, deduplicated findings, triage feedback, and diffs."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any
import uuid

from .models import (
    Disposition,
    Finding,
    SEVERITY_RANK,
    ScanRecord,
    Severity,
    TriageStatus,
    utc_now_iso,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    scan_type TEXT NOT NULL,
    target TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    authorized INTEGER NOT NULL,
    allow_private INTEGER NOT NULL,
    metadata_json TEXT NOT NULL,
    finding_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    asset TEXT NOT NULL,
    location TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    disposition TEXT NOT NULL,
    status TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    cwe TEXT NOT NULL,
    owasp TEXT NOT NULL,
    mitre TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_scan_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_findings (
    scan_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    PRIMARY KEY (scan_id, fingerprint),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id),
    FOREIGN KEY (fingerprint) REFERENCES findings(fingerprint)
);

CREATE TABLE IF NOT EXISTS triage_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    analyst TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (fingerprint) REFERENCES findings(fingerprint)
);
"""


class FindingsStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.executescript(SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "FindingsStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def record_scan(
        self,
        *,
        scan_type: str,
        target: str,
        findings: list[Finding],
        authorized: bool,
        allow_private: bool,
        started_at: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ScanRecord:
        scan_id = uuid.uuid4().hex[:12]
        now = utc_now_iso()
        started = started_at or now
        meta = dict(metadata or {})

        unique_findings: dict[str, Finding] = {f.fingerprint: f for f in findings}

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO scans (
                    scan_id, scan_type, target, started_at, completed_at,
                    authorized, allow_private, metadata_json, finding_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    scan_type,
                    target,
                    started,
                    now,
                    1 if authorized else 0,
                    1 if allow_private else 0,
                    json.dumps(meta, sort_keys=True, ensure_ascii=True),
                    len(unique_findings),
                ),
            )

            for f in unique_findings.values():
                existing = self._conn.execute(
                    "SELECT status, first_seen FROM findings WHERE fingerprint = ?",
                    (f.fingerprint,),
                ).fetchone()

                if existing:
                    # Preserve analyst triage decision across re-scans.
                    preserved_status = existing["status"]
                    self._conn.execute(
                        """
                        UPDATE findings SET
                            title = ?, severity = ?, confidence = ?, disposition = ?,
                            status = ?, description = ?, remediation = ?, cwe = ?,
                            owasp = ?, mitre = ?, evidence_json = ?, last_seen = ?,
                            last_scan_id = ?
                        WHERE fingerprint = ?
                        """,
                        (
                            f.title,
                            f.severity.value,
                            f.confidence,
                            f.disposition.value,
                            preserved_status,
                            f.description,
                            f.remediation,
                            f.cwe,
                            f.owasp,
                            f.mitre,
                            f.evidence_json(),
                            now,
                            scan_id,
                            f.fingerprint,
                        ),
                    )
                else:
                    self._conn.execute(
                        """
                        INSERT INTO findings (
                            fingerprint, rule_id, title, category, asset, location,
                            severity, confidence, disposition, status, description,
                            remediation, cwe, owasp, mitre, evidence_json,
                            first_seen, last_seen, last_scan_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f.fingerprint,
                            f.rule_id,
                            f.title,
                            f.category,
                            f.asset,
                            f.location,
                            f.severity.value,
                            f.confidence,
                            f.disposition.value,
                            f.status.value,
                            f.description,
                            f.remediation,
                            f.cwe,
                            f.owasp,
                            f.mitre,
                            f.evidence_json(),
                            now,
                            now,
                            scan_id,
                        ),
                    )

                self._conn.execute(
                    "INSERT OR IGNORE INTO scan_findings (scan_id, fingerprint) VALUES (?, ?)",
                    (scan_id, f.fingerprint),
                )

        return ScanRecord(
            scan_id=scan_id,
            scan_type=scan_type,
            target=target,
            started_at=started,
            completed_at=now,
            authorized=authorized,
            allow_private=allow_private,
            metadata=meta,
            finding_count=len(unique_findings),
        )

    def _row_to_finding(self, row: sqlite3.Row) -> Finding:
        return Finding(
            rule_id=row["rule_id"],
            title=row["title"],
            category=row["category"],
            asset=row["asset"],
            location=row["location"],
            severity=Severity(row["severity"]),
            confidence=row["confidence"],
            disposition=Disposition(row["disposition"]),
            description=row["description"],
            remediation=row["remediation"],
            cwe=row["cwe"],
            owasp=row["owasp"],
            mitre=row["mitre"],
            evidence=json.loads(row["evidence_json"]),
            status=TriageStatus(row["status"]),
            fingerprint=row["fingerprint"],
        )

    def list_scans(self) -> list[ScanRecord]:
        rows = self._conn.execute(
            "SELECT * FROM scans ORDER BY completed_at DESC, rowid DESC"
        ).fetchall()
        return [
            ScanRecord(
                scan_id=r["scan_id"],
                scan_type=r["scan_type"],
                target=r["target"],
                started_at=r["started_at"],
                completed_at=r["completed_at"],
                authorized=bool(r["authorized"]),
                allow_private=bool(r["allow_private"]),
                metadata=json.loads(r["metadata_json"]),
                finding_count=r["finding_count"],
            )
            for r in rows
        ]

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        r = self._conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not r:
            return None
        return ScanRecord(
            scan_id=r["scan_id"],
            scan_type=r["scan_type"],
            target=r["target"],
            started_at=r["started_at"],
            completed_at=r["completed_at"],
            authorized=bool(r["authorized"]),
            allow_private=bool(r["allow_private"]),
            metadata=json.loads(r["metadata_json"]),
            finding_count=r["finding_count"],
        )

    def list_findings(self, *, scan_id: str | None = None, include_closed: bool = True) -> list[Finding]:
        if scan_id:
            rows = self._conn.execute(
                """
                SELECT f.* FROM findings f
                JOIN scan_findings sf ON sf.fingerprint = f.fingerprint
                WHERE sf.scan_id = ?
                """,
                (scan_id,),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM findings").fetchall()

        items = [self._row_to_finding(r) for r in rows]
        if not include_closed:
            items = [
                f
                for f in items
                if f.status not in {TriageStatus.FALSE_POSITIVE, TriageStatus.REMEDIATED}
            ]
        items.sort(key=lambda f: (-SEVERITY_RANK[f.severity], -f.confidence, f.rule_id, f.location))
        return items

    def record_triage(
        self,
        *,
        fingerprint: str,
        new_status: TriageStatus,
        analyst: str = "analyst",
        note: str = "",
    ) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT fingerprint, status, rule_id FROM findings WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        if not row:
            raise KeyError(f"Finding fingerprint not found: {fingerprint}")

        prev_status = row["status"]
        now = utc_now_iso()
        with self._conn:
            self._conn.execute(
                "UPDATE findings SET status = ? WHERE fingerprint = ?",
                (new_status.value, fingerprint),
            )
            self._conn.execute(
                """
                INSERT INTO triage_events (
                    fingerprint, previous_status, new_status, analyst, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (fingerprint, prev_status, new_status.value, analyst.strip() or "analyst", note.strip(), now),
            )

        return {
            "fingerprint": fingerprint,
            "rule_id": row["rule_id"],
            "previous_status": prev_status,
            "new_status": new_status.value,
            "analyst": analyst.strip() or "analyst",
            "note": note.strip(),
            "created_at": now,
        }

    def list_triage_events(self, fingerprint: str | None = None) -> list[dict[str, Any]]:
        if fingerprint:
            rows = self._conn.execute(
                "SELECT * FROM triage_events WHERE fingerprint = ? ORDER BY event_id DESC",
                (fingerprint,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM triage_events ORDER BY event_id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def compute_rule_metrics(self) -> list[dict[str, Any]]:
        """Compute detection quality / false-positive feedback metrics per rule_id."""
        rows = self._conn.execute(
            """
            SELECT
                rule_id,
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'true_positive' THEN 1 ELSE 0 END) AS true_positives,
                SUM(CASE WHEN status = 'false_positive' THEN 1 ELSE 0 END) AS false_positives,
                SUM(CASE WHEN status = 'detection_gap' THEN 1 ELSE 0 END) AS detection_gaps,
                SUM(CASE WHEN status = 'remediated' THEN 1 ELSE 0 END) AS remediated,
                SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count
            FROM findings
            GROUP BY rule_id
            ORDER BY false_positives DESC, total DESC, rule_id ASC
            """
        ).fetchall()

        metrics: list[dict[str, Any]] = []
        for r in rows:
            tp = int(r["true_positives"])
            fp = int(r["false_positives"])
            denom = tp + fp
            precision = round(tp / denom, 3) if denom > 0 else None
            fp_rate = round(fp / denom, 3) if denom > 0 else None
            metrics.append(
                {
                    "rule_id": r["rule_id"],
                    "total": int(r["total"]),
                    "open": int(r["open_count"]),
                    "true_positives": tp,
                    "false_positives": fp,
                    "detection_gaps": int(r["detection_gaps"]),
                    "remediated": int(r["remediated"]),
                    "precision": precision,
                    "false_positive_rate": fp_rate,
                }
            )
        return metrics

    def diff_scans(self, base_scan_id: str, target_scan_id: str) -> dict[str, list[Finding]]:
        """Return new, resolved, and persistent findings comparing target_scan against base_scan."""
        if not self.get_scan(base_scan_id):
            raise KeyError(f"Base scan not found: {base_scan_id}")
        if not self.get_scan(target_scan_id):
            raise KeyError(f"Target scan not found: {target_scan_id}")

        base = {f.fingerprint: f for f in self.list_findings(scan_id=base_scan_id)}
        target = {f.fingerprint: f for f in self.list_findings(scan_id=target_scan_id)}

        base_keys = set(base.keys())
        target_keys = set(target.keys())

        return {
            "new": sorted(
                [target[k] for k in target_keys - base_keys],
                key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id),
            ),
            "resolved": sorted(
                [base[k] for k in base_keys - target_keys],
                key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id),
            ),
            "persistent": sorted(
                [target[k] for k in base_keys & target_keys],
                key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id),
            ),
        }
