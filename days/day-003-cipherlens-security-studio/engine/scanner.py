"""Core static security scanner: file walking, ignore filtering, rule matching, entropy hunting, and posture grading."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Any, List, Optional, Sequence, Set, Tuple

from .entropy import (
    SECRET_VAR_HINT_RE,
    is_suspicious_high_entropy,
    mask_secret,
    shannon_entropy,
)
from .rules import RULES, SecurityRule

DEFAULT_IGNORE_DIRS: Set[str] = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "env", "dist", "build", ".next", ".nuxt", "coverage", ".pytest_cache",
    ".mypy_cache", ".idea", ".vscode", "target", "vendor", ".cache",
}

DEFAULT_IGNORE_FILES: Set[str] = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "composer.lock", "Gemfile.lock", ".DS_Store",
    ".cipherlensignore",
}

BINARY_EXTS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
    ".mp3", ".mp4", ".wav", ".ogg", ".avi", ".mov", ".mkv",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".jar", ".war", ".whl",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".pyc", ".pyo",
    ".ttf", ".otf", ".woff", ".woff2", ".eot", ".sqlite", ".db",
}

MAX_FILE_BYTES = 1_500_000
SUPPRESSION_RE = re.compile(r"(?i)cipherlens-ignore(?:\s*:\s*([A-Z0-9_-]+))?")
QUOTED_LITERAL_RE = re.compile(r"""(?:["']([A-Za-z0-9+/=_-]{16,200})["']|=[ \t]*([A-Za-z0-9+/=_-]{20,200})(?:\s|$))""")

SEVERITY_WEIGHTS = {
    "CRITICAL": 20,
    "HIGH": 10,
    "MEDIUM": 4,
    "LOW": 1,
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class Finding:
    fingerprint: str
    rule_id: str
    title: str
    category: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    column: int
    match_preview: str
    code_snippet: List[Dict[str, Any]]
    description: str
    remediation: str
    entropy: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _load_ignore_patterns(root: Path) -> List[str]:
    patterns: List[str] = []
    ignore_file = root / ".cipherlensignore"
    if ignore_file.is_file():
        try:
            for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
        except OSError:
            pass
    return patterns


def _matches_ignore(rel_posix: str, filename: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(filename, pat):
            return True
    return False


def _apply_redactions(line: str, spans: List[Tuple[int, int]]) -> str:
    """Apply non-overlapping secret redactions to a line from right to left."""
    if not spans:
        return line[:300]
    merged: List[Tuple[int, int]] = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    out = line
    for s, e in reversed(merged):
        out = out[:s] + mask_secret(out[s:e]) + out[e:]
    return out[:300]


def _build_snippet(redacted_lines: List[str], line_idx: int, context: int = 2) -> List[Dict[str, Any]]:
    start = max(0, line_idx - context)
    end = min(len(redacted_lines), line_idx + context + 1)
    return [
        {
            "line": i + 1,
            "text": redacted_lines[i],
            "highlight": (i == line_idx),
        }
        for i in range(start, end)
    ]


def _rule_applies_to_file(rule: SecurityRule, filename: str, ext: str) -> bool:
    if not rule.file_types:
        return True
    low_name = filename.lower()
    if low_name.startswith(".env") and ".env" in rule.file_types:
        return True
    if filename in rule.file_types:
        return True
    return ext in rule.file_types


def _is_suppressed(line: str, prev_line: str, rule_id: str) -> bool:
    for candidate in (line, prev_line):
        m = SUPPRESSION_RE.search(candidate)
        if m:
            specific = m.group(1)
            if not specific or specific.upper() == rule_id.upper():
                return True
    return False


def _make_fingerprint(rule_id: str, rel_path: str, preview: str, occurrence: int) -> str:
    """Line-shift-resilient fingerprint so drift tracking stays accurate when unrelated lines change."""
    normalized = " ".join(preview.split())
    raw = f"{rule_id}|{rel_path}|{normalized}|{occurrence}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def scan_text(
    content: str,
    rel_path: str = "snippet.js",
    enable_entropy: bool = True,
) -> List[Finding]:
    """Scan a single text/code string for signature matches, SAST sinks, and high-entropy secrets."""
    lines = content.splitlines()
    filename = Path(rel_path).name
    ext = Path(rel_path).suffix.lower()

    raw_hits: List[Dict[str, Any]] = []
    redact_spans_by_line: Dict[int, List[Tuple[int, int]]] = {}
    seen_line_rules: Set[Tuple[int, str]] = set()
    secret_lines: Set[int] = set()
    occurrence_counter: Dict[Tuple[str, str, str], int] = {}

    for idx, line in enumerate(lines):
        if len(line) > 4000:
            continue
        prev_line = lines[idx - 1] if idx > 0 else ""

        # 1. Signature & SAST rules
        for rule in RULES:
            if not _rule_applies_to_file(rule, filename, ext):
                continue
            if _is_suppressed(line, prev_line, rule.rule_id):
                continue
            m = rule.pattern.search(line)
            if not m:
                continue
            key = (idx, rule.rule_id)
            if key in seen_line_rules:
                continue
            seen_line_rules.add(key)

            raw_match = m.group(0)
            preview = mask_secret(raw_match) if rule.redact_match else raw_match[:120]
            if rule.redact_match:
                redact_spans_by_line.setdefault(idx, []).append(m.span())
            if rule.category == "Secret Leak":
                secret_lines.add(idx)

            occ_key = (rule.rule_id, rel_path, " ".join(preview.split()))
            occ_idx = occurrence_counter.get(occ_key, 0)
            occurrence_counter[occ_key] = occ_idx + 1

            raw_hits.append({
                "idx": idx,
                "fingerprint": _make_fingerprint(rule.rule_id, rel_path, preview, occ_idx),
                "rule_id": rule.rule_id,
                "title": rule.title,
                "category": rule.category,
                "severity": rule.severity,
                "cwe": rule.cwe,
                "owasp": rule.owasp,
                "file": rel_path,
                "line": idx + 1,
                "column": m.start() + 1,
                "match_preview": preview,
                "description": rule.description,
                "remediation": rule.remediation,
                "entropy": shannon_entropy(raw_match) if rule.category == "Secret Leak" else None,
            })

        # 2. Context-aware Shannon entropy secret hunter
        if enable_entropy and idx not in secret_lines and not _is_suppressed(line, prev_line, "CL-ENT-001"):
            has_hint = bool(SECRET_VAR_HINT_RE.search(line))
            for m in QUOTED_LITERAL_RE.finditer(line):
                token = m.group(1) or m.group(2) or ""
                if not token:
                    continue
                if is_suspicious_high_entropy(token, has_secret_context=has_hint):
                    ent = shannon_entropy(token)
                    span_group = 1 if m.group(1) else 2
                    span = m.span(span_group)
                    preview = mask_secret(token)
                    redact_spans_by_line.setdefault(idx, []).append(span)

                    occ_key = ("CL-ENT-001", rel_path, " ".join(preview.split()))
                    occ_idx = occurrence_counter.get(occ_key, 0)
                    occurrence_counter[occ_key] = occ_idx + 1

                    raw_hits.append({
                        "idx": idx,
                        "fingerprint": _make_fingerprint("CL-ENT-001", rel_path, preview, occ_idx),
                        "rule_id": "CL-ENT-001",
                        "title": "High-Entropy Secret / Token Candidate",
                        "category": "Secret Leak",
                        "severity": "HIGH" if has_hint else "MEDIUM",
                        "cwe": "CWE-798",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "file": rel_path,
                        "line": idx + 1,
                        "column": span[0] + 1,
                        "match_preview": preview,
                        "description": (
                            f"Unrecognized high-entropy string (Shannon entropy {ent:.2f} bits/char, "
                            f"length {len(token)}) detected in {'a secret-named assignment' if has_hint else 'a literal value'}."
                        ),
                        "remediation": "Verify whether this literal is a real secret/API token; if so, rotate it and inject via environment variables, or annotate with `cipherlens-ignore: CL-ENT-001`.",
                        "entropy": ent,
                    })
                    break

    # Pre-redact every line in the file so adjacent context snippets never expose another line's raw secret
    redacted_lines = [
        _apply_redactions(ln, redact_spans_by_line.get(i, []))
        for i, ln in enumerate(lines)
    ]

    findings: List[Finding] = []
    for hit in raw_hits:
        idx = hit.pop("idx")
        hit["code_snippet"] = _build_snippet(redacted_lines, idx, context=2)
        findings.append(Finding(**hit))

    return findings


def compute_posture_score(findings: Sequence[Finding]) -> Tuple[int, str]:
    """Compute a 0-100 security posture score and A+ to F grade."""
    if not findings:
        return 100, "A+"
    penalty = 0
    for f in findings:
        penalty += SEVERITY_WEIGHTS.get(f.severity, 1)
    score = max(0, round(100 - min(100, penalty * 1.15 if penalty <= 40 else 46 + (penalty - 40) * 0.45)))
    if score >= 95:
        grade = "A+"
    elif score >= 88:
        grade = "A"
    elif score >= 78:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 48:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def build_scan_report(
    target_label: str,
    findings: List[Finding],
    files_scanned: int,
    lines_scanned: int,
    skipped_files: int,
    elapsed_ms: int,
) -> Dict[str, Any]:
    """Assemble full structured scan report with severity, OWASP, category, and per-file risk maps."""
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line))
    score, grade = compute_posture_score(findings)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    category_counts: Dict[str, int] = {}
    owasp_counts: Dict[str, int] = {}
    file_risk: Dict[str, Dict[str, Any]] = {}

    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        category_counts[f.category] = category_counts.get(f.category, 0) + 1
        owasp_counts[f.owasp] = owasp_counts.get(f.owasp, 0) + 1

        entry = file_risk.setdefault(
            f.file,
            {"file": f.file, "total": 0, "risk_points": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        )
        entry["total"] += 1
        entry[f.severity] += 1
        entry["risk_points"] += SEVERITY_WEIGHTS.get(f.severity, 1)

    hotspots = sorted(file_risk.values(), key=lambda x: (-x["risk_points"], x["file"]))

    return {
        "tool": "CipherLens Security Studio",
        "version": "1.0.0",
        "timestamp": int(time.time()),
        "target": target_label,
        "summary": {
            "score": score,
            "grade": grade,
            "total_findings": len(findings),
            "files_scanned": files_scanned,
            "lines_scanned": lines_scanned,
            "skipped_files": skipped_files,
            "elapsed_ms": elapsed_ms,
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "owasp_counts": owasp_counts,
        },
        "file_hotspots": hotspots,
        "findings": [f.to_dict() for f in findings],
    }


def scan_path(target: str | Path, enable_entropy: bool = True) -> Dict[str, Any]:
    """Walk a local file or directory, scan all eligible source/config files, and build a structured report."""
    t0 = time.perf_counter()
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    findings: List[Finding] = []
    files_scanned = 0
    lines_scanned = 0
    skipped_files = 0

    if root.is_file():
        try:
            raw = root.read_bytes()
            if len(raw) <= MAX_FILE_BYTES and not _is_binary_bytes(raw[:2048]):
                text = raw.decode("utf-8", errors="replace")
                lines_scanned += text.count("\n") + 1
                files_scanned += 1
                findings.extend(scan_text(text, rel_path=root.name, enable_entropy=enable_entropy))
            else:
                skipped_files += 1
        except OSError:
            skipped_files += 1
    else:
        ignore_patterns = _load_ignore_patterns(root)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in sorted(dirnames)
                if d not in DEFAULT_IGNORE_DIRS and not _matches_ignore(d, d, ignore_patterns)
            ]
            for fname in sorted(filenames):
                full_path = Path(dirpath) / fname
                rel_posix = full_path.relative_to(root).as_posix()
                ext = full_path.suffix.lower()

                if fname in DEFAULT_IGNORE_FILES or ext in BINARY_EXTS or _matches_ignore(rel_posix, fname, ignore_patterns):
                    skipped_files += 1
                    continue

                try:
                    stat = full_path.stat()
                    if stat.st_size > MAX_FILE_BYTES or stat.st_size == 0:
                        skipped_files += 1
                        continue
                    raw = full_path.read_bytes()
                    if _is_binary_bytes(raw[:2048]):
                        skipped_files += 1
                        continue
                    text = raw.decode("utf-8", errors="replace")
                except OSError:
                    skipped_files += 1
                    continue

                files_scanned += 1
                lines_scanned += text.count("\n") + 1
                findings.extend(scan_text(text, rel_path=rel_posix, enable_entropy=enable_entropy))

    elapsed_ms = max(1, round((time.perf_counter() - t0) * 1000))
    return build_scan_report(
        target_label=str(root),
        findings=findings,
        files_scanned=files_scanned,
        lines_scanned=lines_scanned,
        skipped_files=skipped_files,
        elapsed_ms=elapsed_ms,
    )


def scan_snippet(code: str, filename: str = "snippet.js", enable_entropy: bool = True) -> Dict[str, Any]:
    """Scan an inline code snippet pasted in the Web Studio or CLI."""
    t0 = time.perf_counter()
    safe_name = Path(filename or "snippet.js").name
    findings = scan_text(code, rel_path=safe_name, enable_entropy=enable_entropy)
    elapsed_ms = max(1, round((time.perf_counter() - t0) * 1000))
    return build_scan_report(
        target_label=f"inline:{safe_name}",
        findings=findings,
        files_scanned=1,
        lines_scanned=code.count("\n") + (1 if code else 0),
        skipped_files=0,
        elapsed_ms=elapsed_ms,
    )
