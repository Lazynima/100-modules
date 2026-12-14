#!/usr/bin/env python3
"""CipherLens Security Studio CLI — Local SAST, Secret/Entropy Scanner, Workbench & Web Studio."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, Any

from engine.crypto_lab import generate_secure_credentials, inspect_jwt
from engine.entropy import analyze_string_entropy
from engine.history import ScanHistoryDB
from engine.reporters import to_html_report, to_json_report, to_markdown_report, to_sarif_report
from engine.scanner import SEVERITY_ORDER, scan_path
from server import APP_ROOT, DEMO_DIR, start_server


def _print_table_report(report: Dict[str, Any]) -> None:
    s = report["summary"]
    sev = s["severity_counts"]
    print("=" * 72)
    print(f" CIPHERLENS SECURITY AUDIT | Score: {s['score']}/100 (Grade {s['grade']})")
    print("=" * 72)
    print(f" Target  : {report['target']}")
    print(f" Scanned : {s['files_scanned']} files | {s['lines_scanned']:,} lines | {s['elapsed_ms']} ms")
    print(
        f" Findings: {s['total_findings']} total "
        f"(CRITICAL={sev['CRITICAL']} HIGH={sev['HIGH']} MEDIUM={sev['MEDIUM']} LOW={sev['LOW']})"
    )
    print("-" * 72)

    findings = report.get("findings", [])
    if not findings:
        print(" [OK] Clean audit — zero vulnerabilities or secret leaks detected.")
        print("=" * 72)
        return

    for idx, f in enumerate(findings, 1):
        print(f" {idx:02d}. [{f['severity']:8s}] {f['rule_id']} | {f['title']}")
        print(f"     Location : {f['file']}:{f['line']} ({f['cwe']})")
        print(f"     Evidence : {f['match_preview']}")
        print(f"     Fix      : {f['remediation']}")
        print("-" * 72)


def _export_or_print(report: Dict[str, Any], fmt: str, output_path: str | None) -> None:
    if fmt == "table" and not output_path:
        _print_table_report(report)
        return

    if fmt == "sarif":
        rendered = to_sarif_report(report)
    elif fmt == "html":
        rendered = to_html_report(report)
    elif fmt in ("md", "markdown"):
        rendered = to_markdown_report(report)
    else:
        rendered = to_json_report(report)

    if output_path:
        Path(output_path).write_text(rendered, encoding="utf-8")
        print(f"Report written to {output_path} ({fmt.upper()}).")
    else:
        print(rendered)


def _check_fail_threshold(report: Dict[str, Any], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_ORDER.get(fail_on.upper())
    if threshold is None:
        return 0
    for f in report.get("findings", []):
        if SEVERITY_ORDER.get(f["severity"], 9) <= threshold:
            return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cipherlens",
        description="CipherLens Security Studio — Zero-Dependency SAST, Secret & Entropy Auditor",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a local file or directory")
    p_scan.add_argument("target", help="Path to directory or file to scan")
    p_scan.add_argument("--format", choices=["table", "json", "sarif", "md", "html"], default="table")
    p_scan.add_argument("--output", "-o", help="Write formatted report to a file")
    p_scan.add_argument("--no-entropy", action="store_true", help="Disable Shannon entropy secret hunter")
    p_scan.add_argument("--no-history", action="store_true", help="Do not record scan in SQLite history")
    p_scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="Exit with code 2 if finding >= severity")

    p_demo = sub.add_parser("demo", help="Scan the bundled intentionally-vulnerable demo microservice")
    p_demo.add_argument("--format", choices=["table", "json", "sarif", "md", "html"], default="table")
    p_demo.add_argument("--output", "-o", help="Write formatted report to a file")

    p_serve = sub.add_parser("serve", help="Launch the interactive CipherLens Web Studio")
    p_serve.add_argument("--port", type=int, default=8765, help="Localhost port (default: 8765)")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser")

    p_ent = sub.add_parser("entropy", help="Analyze Shannon entropy and crack time of a string/token")
    p_ent.add_argument("value", help="Token or password string to analyze")

    p_jwt = sub.add_parser("jwt", help="Decode and security-audit a JWT token")
    p_jwt.add_argument("token", help="JWT string (with or without Bearer prefix)")

    p_gen = sub.add_parser("keygen", help="Generate cryptographically secure keys, secrets, and passwords")
    p_gen.add_argument("--length", type=int, default=32)

    p_hist = sub.add_parser("history", help="View recorded local scan history")
    p_hist.add_argument("--limit", type=int, default=15)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        start_server(port=args.port, open_browser=not args.no_browser)
        return 0

    if args.command == "demo":
        report = scan_path(DEMO_DIR, enable_entropy=True)
        _export_or_print(report, args.format, args.output)
        return 0

    if args.command == "scan":
        report = scan_path(args.target, enable_entropy=not args.no_entropy)
        if not args.no_history:
            db = ScanHistoryDB(APP_ROOT / ".cipherlens_history.db")
            db.record_scan(report)
        _export_or_print(report, args.format, args.output)
        return _check_fail_threshold(report, args.fail_on)

    if args.command == "entropy":
        print(json.dumps(analyze_string_entropy(args.value), indent=2))
        return 0

    if args.command == "jwt":
        print(json.dumps(inspect_jwt(args.token), indent=2))
        return 0

    if args.command == "keygen":
        print(json.dumps(generate_secure_credentials(args.length), indent=2))
        return 0

    if args.command == "history":
        db = ScanHistoryDB(APP_ROOT / ".cipherlens_history.db")
        print(json.dumps(db.list_scans(args.limit), indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
