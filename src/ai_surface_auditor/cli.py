"""Command-line interface for ai-surface-auditor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .http_client import UnsafeTargetError
from .lab import run_local_lab_server
from .models import TriageStatus
from .reporting import (
    render_ciso_html,
    render_ciso_markdown,
    render_disclosure_markdown,
    render_sarif,
)
from .secret_validator import scan_path_for_secrets
from .store import FindingsStore
from .surface_scanner import scan_url_surface

DEFAULT_DB = "data/findings.db"


def _print_findings_table(findings) -> None:
    if not findings:
        print("No findings.")
        return
    for f in findings:
        print(
            f"[{f.severity.value:<8}] {f.fingerprint[:10]}  {f.rule_id:<26} "
            f"{f.disposition.value:<20} ({f.status.value})  {f.location}"
        )


def _write_report_bundle(
    store: FindingsStore,
    out_dir: Path,
    *,
    scope_label: str,
    scan_id: str | None = None,
) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings = store.list_findings(scan_id=scan_id)
    metrics = store.compute_rule_metrics()

    paths = {
        "ciso_md": out_dir / "ciso_summary.md",
        "ciso_html": out_dir / "ciso_summary.html",
        "disclosure_md": out_dir / "disclosure_report.md",
        "sarif": out_dir / "findings.sarif.json",
        "json": out_dir / "findings.json",
    }
    paths["ciso_md"].write_text(
        render_ciso_markdown(findings, scope_label=scope_label, rule_metrics=metrics),
        encoding="utf-8",
    )
    paths["ciso_html"].write_text(
        render_ciso_html(findings, scope_label=scope_label, rule_metrics=metrics),
        encoding="utf-8",
    )
    paths["disclosure_md"].write_text(
        render_disclosure_markdown(findings, scope_label=scope_label),
        encoding="utf-8",
    )
    paths["sarif"].write_text(
        json.dumps(render_sarif(findings), indent=2),
        encoding="utf-8",
    )
    paths["json"].write_text(
        json.dumps([f.to_dict() for f in findings], indent=2),
        encoding="utf-8",
    )
    return {k: str(v) for k, v in paths.items()}


def _cmd_scan_url(args: argparse.Namespace) -> int:
    if not args.authorized:
        print(
            "ERROR: Active URL probing requires explicit --authorized confirmation "
            "that you own or have written permission to assess the target.",
            file=sys.stderr,
        )
        return 2
    try:
        findings, meta = scan_url_surface(
            args.url,
            allow_private=args.allow_private,
            timeout=args.timeout,
        )
    except UnsafeTargetError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 3

    with FindingsStore(args.db) as store:
        rec = store.record_scan(
            scan_type="url_surface",
            target=meta["target"],
            findings=findings,
            authorized=True,
            allow_private=args.allow_private,
            metadata=meta,
        )
    print(f"Scan {rec.scan_id} complete: {rec.finding_count} finding(s) recorded in {args.db}")
    _print_findings_table(findings)
    return 0


def _cmd_scan_secrets(args: argparse.Namespace) -> int:
    if args.verify_live and not args.authorized:
        print(
            "ERROR: --verify-live sends read-only auth checks to provider APIs and requires --authorized.",
            file=sys.stderr,
        )
        return 2
    findings, stats = scan_path_for_secrets(
        args.path,
        verify_live=args.verify_live,
        verify_all=args.verify_all,
    )
    with FindingsStore(args.db) as store:
        rec = store.record_scan(
            scan_type="secret_exposure",
            target=str(Path(args.path).resolve()),
            findings=findings,
            authorized=bool(args.authorized or not args.verify_live),
            allow_private=False,
            metadata=stats,
        )
    print(
        f"Scan {rec.scan_id} complete: {stats['files_scanned']} file(s) scanned, "
        f"{rec.finding_count} finding(s) recorded in {args.db}"
    )
    _print_findings_table(findings)
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    with FindingsStore(args.db) as store:
        if args.scans:
            for s in store.list_scans():
                print(
                    f"{s.scan_id}  {s.completed_at}  {s.scan_type:<16} "
                    f"findings={s.finding_count:<3}  {s.target}"
                )
            return 0
        findings = store.list_findings(scan_id=args.scan_id, include_closed=not args.open_only)
    _print_findings_table(findings)
    return 0


def _cmd_triage(args: argparse.Namespace) -> int:
    with FindingsStore(args.db) as store:
        # Allow short unique fingerprint prefix convenience
        target_fp = args.fingerprint
        if len(target_fp) < 24:
            matches = [
                f.fingerprint
                for f in store.list_findings()
                if f.fingerprint.startswith(target_fp)
            ]
            if len(matches) != 1:
                print(
                    f"ERROR: fingerprint prefix {target_fp!r} matched {len(matches)} finding(s).",
                    file=sys.stderr,
                )
                return 2
            target_fp = matches[0]
        event = store.record_triage(
            fingerprint=target_fp,
            new_status=TriageStatus(args.status),
            analyst=args.analyst,
            note=args.note,
        )
    print(json.dumps(event, indent=2))
    return 0


def _cmd_metrics(args: argparse.Namespace) -> int:
    with FindingsStore(args.db) as store:
        metrics = store.compute_rule_metrics()
    if args.json:
        print(json.dumps(metrics, indent=2))
        return 0
    if not metrics:
        print("No findings in store yet.")
        return 0
    print(f"{'RULE ID':<28} {'TOT':>4} {'OPEN':>4} {'TP':>4} {'FP':>4} {'GAP':>4} {'PREC':>6}")
    for m in metrics:
        prec = f"{m['precision']:.0%}" if m["precision"] is not None else "n/a"
        print(
            f"{m['rule_id']:<28} {m['total']:>4} {m['open']:>4} "
            f"{m['true_positives']:>4} {m['false_positives']:>4} {m['detection_gaps']:>4} {prec:>6}"
        )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    with FindingsStore(args.db) as store:
        result = store.diff_scans(args.base_scan, args.target_scan)
    print(
        f"Diff {args.base_scan} -> {args.target_scan}: "
        f"new={len(result['new'])}, resolved={len(result['resolved'])}, persistent={len(result['persistent'])}"
    )
    for bucket in ("new", "resolved", "persistent"):
        if result[bucket]:
            print(f"\n== {bucket.upper()} ==")
            _print_findings_table(result[bucket])
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    with FindingsStore(args.db) as store:
        written = _write_report_bundle(
            store,
            Path(args.out_dir),
            scope_label=args.scope,
            scan_id=args.scan_id,
        )
    print("Generated deliverables:")
    for key, path in written.items():
        print(f"  {key:<14} {path}")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    """Spin up local-only 127.0.0.1 synthetic lab, scan it, triage sample findings, and generate reports."""
    with run_local_lab_server() as (base_url, _real_tok, _placeholder_tok):
        findings, meta = scan_url_surface(base_url, allow_private=True, timeout=5.0)
        with FindingsStore(args.db) as store:
            rec = store.record_scan(
                scan_type="local_lab_demo",
                target=base_url,
                findings=findings,
                authorized=True,
                allow_private=True,
                metadata=meta,
            )
            # Record realistic analyst triage feedback so metrics & reports show the full loop.
            for f in store.list_findings(scan_id=rec.scan_id):
                if f.rule_id == "AI-MCP-RISKY-TOOLS":
                    store.record_triage(
                        fingerprint=f.fingerprint,
                        new_status=TriageStatus.TRUE_POSITIVE,
                        analyst="demo-analyst",
                        note="Confirmed unauthenticated shell/file/DB tools exposed in local lab.",
                    )
                elif f.rule_id == "SEC-OPENAI-PROJECT" and f.disposition.value == "LIKELY_PLACEHOLDER":
                    store.record_triage(
                        fingerprint=f.fingerprint,
                        new_status=TriageStatus.FALSE_POSITIVE,
                        analyst="demo-analyst",
                        note="Confirmed synthetic documentation placeholder; suppressed as noise.",
                    )
            written = _write_report_bundle(
                store,
                Path(args.out_dir),
                scope_label=f"Local Synthetic AI Lab ({base_url})",
                scan_id=rec.scan_id,
            )
            final_findings = store.list_findings(scan_id=rec.scan_id)
    print(f"Local lab demo complete (scan {rec.scan_id}): {rec.finding_count} finding(s)")
    _print_findings_table(final_findings)
    print("\nDeliverables:")
    for key, path in written.items():
        print(f"  {key:<14} {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-audit",
        description="Authorized AI/MCP attack surface scanner, credential validator, triage feedback store, and CISO/disclosure reporter.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_url = sub.add_parser("scan-url", help="Probe an authorized URL for MCP, Vector DB, LLM gateway, and bundle leaks")
    p_url.add_argument("url")
    p_url.add_argument("--authorized", action="store_true", help="Confirm written authorization to scan this target")
    p_url.add_argument("--allow-private", action="store_true", help="Allow loopback/RFC1918 targets for internal/lab assessments")
    p_url.add_argument("--timeout", type=float, default=5.0)
    p_url.add_argument("--db", default=DEFAULT_DB)
    p_url.set_defaults(func=_cmd_scan_url)

    p_sec = sub.add_parser("scan-secrets", help="Scan local files/directory for exposed AI/cloud secrets")
    p_sec.add_argument("path")
    p_sec.add_argument("--verify-live", action="store_true", help="Opt-in read-only API check for supported providers")
    p_sec.add_argument("--verify-all", action="store_true", help="Include LIKELY_PLACEHOLDER matches during live verification")
    p_sec.add_argument("--authorized", action="store_true", help="Required with --verify-live")
    p_sec.add_argument("--db", default=DEFAULT_DB)
    p_sec.set_defaults(func=_cmd_scan_secrets)

    p_list = sub.add_parser("list", help="List persisted scans or findings")
    p_list.add_argument("--db", default=DEFAULT_DB)
    p_list.add_argument("--scans", action="store_true")
    p_list.add_argument("--scan-id", default=None)
    p_list.add_argument("--open-only", action="store_true")
    p_list.set_defaults(func=_cmd_list)

    p_triage = sub.add_parser("triage", help="Record analyst triage feedback (TP/FP/gap/remediated)")
    p_triage.add_argument("fingerprint")
    p_triage.add_argument("status", choices=[s.value for s in TriageStatus])
    p_triage.add_argument("--analyst", default="analyst")
    p_triage.add_argument("--note", default="")
    p_triage.add_argument("--db", default=DEFAULT_DB)
    p_triage.set_defaults(func=_cmd_triage)

    p_met = sub.add_parser("metrics", help="Show rule precision and false-positive rate feedback metrics")
    p_met.add_argument("--db", default=DEFAULT_DB)
    p_met.add_argument("--json", action="store_true")
    p_met.set_defaults(func=_cmd_metrics)

    p_diff = sub.add_parser("diff", help="Diff two scans to show new, resolved, and persistent findings")
    p_diff.add_argument("base_scan")
    p_diff.add_argument("target_scan")
    p_diff.add_argument("--db", default=DEFAULT_DB)
    p_diff.set_defaults(func=_cmd_diff)

    p_rep = sub.add_parser("report", help="Generate CISO MD/HTML, Responsible Disclosure MD, JSON, and SARIF 2.1.0")
    p_rep.add_argument("--db", default=DEFAULT_DB)
    p_rep.add_argument("--out-dir", default="out")
    p_rep.add_argument("--scope", default="Authorized AI Assessment")
    p_rep.add_argument("--scan-id", default=None)
    p_rep.set_defaults(func=_cmd_report)

    p_demo = sub.add_parser("demo", help="Run end-to-end verification against local 127.0.0.1 synthetic AI lab")
    p_demo.add_argument("--db", default="data/demo.db")
    p_demo.add_argument("--out-dir", default="out/demo")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
