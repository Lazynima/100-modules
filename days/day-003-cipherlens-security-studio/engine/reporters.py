"""Export engines: SARIF 2.1.0 (GitHub Code Scanning), Standalone XSS-Safe HTML, Markdown, and JSON."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Dict, Any, List


def to_json_report(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2)


def to_sarif_report(report: Dict[str, Any]) -> str:
    """Export findings in SARIF 2.1.0 schema compatible with GitHub Code Scanning."""
    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
    }

    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in report.get("findings", []):
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f["title"].replace(" ", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {"text": f["remediation"]},
                "properties": {
                    "tags": [f["category"], f["cwe"], f["owasp"]],
                    "security-severity": (
                        "9.5" if f["severity"] == "CRITICAL"
                        else "7.5" if f["severity"] == "HIGH"
                        else "5.0" if f["severity"] == "MEDIUM"
                        else "2.5"
                    ),
                },
            }

        results.append({
            "ruleId": rid,
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']} ({f['cwe']}): {f['description']}"},
            "fingerprints": {"cipherlens/v1": f["fingerprint"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {
                            "startLine": f["line"],
                            "startColumn": f.get("column", 1),
                        },
                    }
                }
            ],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CipherLens Security Studio",
                        "version": report.get("version", "1.0.0"),
                        "informationUri": "https://github.com/cipherlens-security-studio",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def to_markdown_report(report: Dict[str, Any]) -> str:
    """Generate a clean Markdown executive audit report ready for GitHub PRs or Issues."""
    s = report["summary"]
    sev = s["severity_counts"]
    ts = datetime.fromtimestamp(report["timestamp"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        "# CipherLens Security Audit Report",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Scanned At:** {ts}",
        f"- **Security Score:** **{s['score']}/100 (Grade {s['grade']})**",
        f"- **Coverage:** {s['files_scanned']} files | {s['lines_scanned']:,} lines | {s['elapsed_ms']} ms",
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Total |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {sev['CRITICAL']} | {sev['HIGH']} | {sev['MEDIUM']} | {sev['LOW']} | **{s['total_findings']}** |",
        "",
    ]

    findings = report.get("findings", [])
    if not findings:
        lines.append("> No security issues or secret leaks were detected in this scan.")
        return "\n".join(lines) + "\n"

    lines.append("## Detailed Findings")
    lines.append("")
    for idx, f in enumerate(findings, 1):
        lines.extend([
            f"### {idx}. [{f['severity']}] {f['title']} (`{f['rule_id']}`)",
            f"- **Location:** `{f['file']}:{f['line']}`",
            f"- **Classification:** {f['category']} | `{f['cwe']}` | {f['owasp']}",
            f"- **Evidence:** `{f['match_preview']}`",
            f"- **Why It Matters:** {f['description']}",
            f"- **Remediation:** {f['remediation']}",
            "",
        ])

    return "\n".join(lines)


def to_html_report(report: Dict[str, Any]) -> str:
    """Generate a self-contained, strictly XSS-escaped standalone HTML audit report."""
    esc = html.escape
    s = report["summary"]
    sev = s["severity_counts"]
    ts = datetime.fromtimestamp(report["timestamp"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    finding_cards: List[str] = []
    for f in report.get("findings", []):
        sev_cls = esc(f["severity"].lower())
        code_lines = []
        for ln in f.get("code_snippet", []):
            hi = " hi" if ln.get("highlight") else ""
            code_lines.append(
                f'<div class="cl{hi}"><span class="ln">{int(ln["line"])}</span>'
                f'<code>{esc(str(ln["text"]))}</code></div>'
            )
        finding_cards.append(f"""
        <article class="finding sev-{sev_cls}">
          <div class="f-head">
            <span class="badge {sev_cls}">{esc(f["severity"])}</span>
            <h3>{esc(f["title"])}</h3>
            <span class="meta">{esc(f["rule_id"])} · {esc(f["cwe"])}</span>
          </div>
          <div class="f-loc">{esc(f["file"])}:{int(f["line"])} · {esc(f["category"])}</div>
          <div class="code-box">{"".join(code_lines)}</div>
          <p class="desc">{esc(f["description"])}</p>
          <div class="fix"><strong>Remediation:</strong> {esc(f["remediation"])}</div>
        </article>
        """)

    cards_html = "\n".join(finding_cards) if finding_cards else '<div class="empty">Zero security findings detected. Clean audit.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CipherLens Security Report — {esc(report["target"])}</title>
<style>
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:#0b0f17; color:#e6edf7; line-height:1.5; padding:32px 20px; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; gap:20px; background:#121826; border:1px solid #243047; border-radius:14px; padding:22px 26px; margin-bottom:22px; }}
  h1 {{ margin:0 0 6px; font-size:22px; }}
  .sub {{ color:#8fa0bc; font-size:13px; }}
  .score {{ text-align:center; background:#172133; border:1px solid #2c3c5a; border-radius:12px; padding:12px 20px; min-width:110px; }}
  .score .num {{ font-size:30px; font-weight:800; color:#38bdf8; }}
  .stats {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:24px; }}
  .stat {{ background:#121826; border:1px solid #243047; border-radius:10px; padding:14px; text-align:center; }}
  .stat b {{ display:block; font-size:24px; }}
  .finding {{ background:#121826; border:1px solid #243047; border-left:4px solid #64748b; border-radius:10px; padding:18px; margin-bottom:16px; }}
  .finding.sev-critical {{ border-left-color:#ef4444; }}
  .finding.sev-high {{ border-left-color:#f97316; }}
  .finding.sev-medium {{ border-left-color:#eab308; }}
  .finding.sev-low {{ border-left-color:#38bdf8; }}
  .f-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .f-head h3 {{ margin:0; font-size:16px; }}
  .meta {{ margin-left:auto; color:#8fa0bc; font-size:12px; font-family:monospace; }}
  .f-loc {{ color:#93c5fd; font-family:monospace; font-size:12px; margin:6px 0 12px; }}
  .badge {{ font-size:11px; font-weight:700; padding:3px 8px; border-radius:6px; text-transform:uppercase; }}
  .badge.critical {{ background:rgba(239,68,68,.18); color:#fca5a5; }}
  .badge.high {{ background:rgba(249,115,22,.18); color:#fdba74; }}
  .badge.medium {{ background:rgba(234,179,8,.18); color:#fde047; }}
  .badge.low {{ background:rgba(56,189,248,.18); color:#7dd3fc; }}
  .code-box {{ background:#090d14; border:1px solid #1e293b; border-radius:8px; padding:10px 0; overflow-x:auto; font-family:ui-monospace,Consolas,monospace; font-size:12px; margin-bottom:12px; }}
  .cl {{ display:flex; gap:12px; padding:2px 12px; white-space:pre; }}
  .cl.hi {{ background:rgba(239,68,68,.16); }}
  .ln {{ color:#64748b; min-width:34px; text-align:right; user-select:none; }}
  .desc {{ margin:0 0 10px; font-size:13.5px; color:#cbd5e1; }}
  .fix {{ background:rgba(16,185,129,.1); border:1px solid rgba(16,185,129,.3); color:#a7f3d0; padding:10px 12px; border-radius:8px; font-size:13px; }}
  .empty {{ background:#121826; border:1px solid #10b981; color:#6ee7b7; padding:28px; text-align:center; border-radius:12px; font-weight:600; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>CipherLens Security Audit Report</h1>
      <div class="sub">Target: {esc(report["target"])} · Scanned: {esc(ts)} · {int(s["files_scanned"])} files ({int(s["lines_scanned"]):,} lines) in {int(s["elapsed_ms"])} ms</div>
    </div>
    <div class="score">
      <div class="num">{int(s["score"])}</div>
      <div class="sub">Grade {esc(s["grade"])}</div>
    </div>
  </header>
  <section class="stats">
    <div class="stat"><b style="color:#f87171">{int(sev["CRITICAL"])}</b><span class="sub">Critical</span></div>
    <div class="stat"><b style="color:#fb923c">{int(sev["HIGH"])}</b><span class="sub">High</span></div>
    <div class="stat"><b style="color:#facc15">{int(sev["MEDIUM"])}</b><span class="sub">Medium</span></div>
    <div class="stat"><b style="color:#38bdf8">{int(sev["LOW"])}</b><span class="sub">Low</span></div>
  </section>
  {cards_html}
</div>
</body>
</html>
"""
