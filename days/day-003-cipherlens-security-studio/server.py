"""Hardened localhost-only HTTP server and REST API for CipherLens Security Studio."""

from __future__ import annotations

import json
import mimetypes
import secrets
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Any, Optional, Tuple
from urllib.parse import urlparse

from engine.crypto_lab import compute_hashes, generate_secure_credentials, inspect_jwt
from engine.entropy import analyze_string_entropy
from engine.history import ScanHistoryDB
from engine.reporters import to_html_report, to_json_report, to_markdown_report, to_sarif_report
from engine.rules import RULES
from engine.scanner import scan_path, scan_snippet

APP_ROOT = Path(__file__).resolve().parent
WEB_DIR = APP_ROOT / "web"
DEMO_DIR = APP_ROOT / "demo_target"
MAX_BODY_BYTES = 2_000_000


class StudioServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], db_path: Optional[Path] = None):
        self.session_token = secrets.token_urlsafe(24)
        self.history_db = ScanHistoryDB(db_path or (APP_ROOT / ".cipherlens_history.db"))
        self.last_report: Optional[Dict[str, Any]] = None
        super().__init__(server_address, StudioRequestHandler)


class StudioRequestHandler(BaseHTTPRequestHandler):
    server: StudioServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, status: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request payload exceeds size limit")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _verify_csrf(self) -> bool:
        token = self.headers.get("X-CipherLens-Token", "")
        return secrets.compare_digest(token, self.server.session_token)

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        if ".." in Path(rel).parts or "\\" in rel:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Path traversal blocked"})
            return

        candidate = (WEB_DIR / rel).resolve()
        try:
            candidate.relative_to(WEB_DIR.resolve())
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Path outside static root"})
            return

        if not candidate.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Asset not found"})
            return

        mime, _ = mimetypes.guess_type(str(candidate))
        content_type = mime or "application/octet-stream"
        data = candidate.read_bytes()

        if candidate.name == "index.html":
            html_text = data.decode("utf-8").replace("__CIPHERLENS_TOKEN__", self.server.session_token)
            data = html_text.encode("utf-8")
            content_type = "text/html; charset=utf-8"
        elif candidate.suffix == ".js":
            content_type = "application/javascript; charset=utf-8"
        elif candidate.suffix == ".css":
            content_type = "text/css; charset=utf-8"

        self._send_bytes(HTTPStatus.OK, data, content_type)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {
                "status": "ok",
                "tool": "CipherLens Security Studio",
                "version": "1.0.0",
                "rules_loaded": len(RULES) + 1,
                "demo_path": str(DEMO_DIR),
                "default_workspace": str(APP_ROOT),
            })
            return

        if path == "/api/rules":
            rules_payload = [
                {
                    "rule_id": r.rule_id,
                    "title": r.title,
                    "category": r.category,
                    "severity": r.severity,
                    "cwe": r.cwe,
                    "owasp": r.owasp,
                    "description": r.description,
                    "remediation": r.remediation,
                }
                for r in RULES
            ]
            rules_payload.append({
                "rule_id": "CL-ENT-001",
                "title": "High-Entropy Secret / Token Candidate",
                "category": "Secret Leak",
                "severity": "HIGH",
                "cwe": "CWE-798",
                "owasp": "A07:2021 Identification and Authentication Failures",
                "description": "Context-aware Shannon entropy detector for unknown API keys, tokens, and secrets.",
                "remediation": "Rotate leaked tokens and inject secrets from environment variables or a secret manager.",
            })
            self._send_json(HTTPStatus.OK, {"rules": rules_payload})
            return

        if path == "/api/sample-snippet":
            sample_file = DEMO_DIR / "api_routes.js"
            code_text = sample_file.read_text(encoding="utf-8") if sample_file.is_file() else ""
            self._send_json(HTTPStatus.OK, {"filename": "api_routes.js", "code": code_text})
            return

        if path == "/api/history":
            self._send_json(HTTPStatus.OK, {"scans": self.server.history_db.list_scans(40)})
            return

        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self._verify_csrf():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing X-CipherLens-Token header"})
            return

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid request JSON: {exc}"})
            return

        try:
            if path == "/api/scan/demo":
                report = scan_path(DEMO_DIR, enable_entropy=bool(body.get("enable_entropy", True)))
                hist = self.server.history_db.record_scan(report)
                report["history"] = hist
                self.server.last_report = report
                self._send_json(HTTPStatus.OK, report)
                return

            if path == "/api/scan/path":
                target = str(body.get("path", "")).strip()
                if not target:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please provide a local directory or file path."})
                    return
                report = scan_path(target, enable_entropy=bool(body.get("enable_entropy", True)))
                hist = self.server.history_db.record_scan(report)
                report["history"] = hist
                self.server.last_report = report
                self._send_json(HTTPStatus.OK, report)
                return

            if path == "/api/scan/snippet":
                code = str(body.get("code", ""))
                filename = str(body.get("filename", "snippet.js")).strip() or "snippet.js"
                if not code.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please paste code to analyze."})
                    return
                report = scan_snippet(code, filename=filename, enable_entropy=bool(body.get("enable_entropy", True)))
                self.server.last_report = report
                self._send_json(HTTPStatus.OK, report)
                return

            if path == "/api/export":
                fmt = str(body.get("format", "json")).lower()
                report = body.get("report") or self.server.last_report
                if not isinstance(report, dict) or "summary" not in report:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No scan report available to export."})
                    return

                if fmt == "sarif":
                    payload = to_sarif_report(report).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, payload, "application/sarif+json; charset=utf-8",
                                     {"Content-Disposition": 'attachment; filename="cipherlens-report.sarif"'})
                elif fmt == "html":
                    payload = to_html_report(report).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, payload, "text/html; charset=utf-8",
                                     {"Content-Disposition": 'attachment; filename="cipherlens-report.html"'})
                elif fmt in ("md", "markdown"):
                    payload = to_markdown_report(report).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, payload, "text/markdown; charset=utf-8",
                                     {"Content-Disposition": 'attachment; filename="cipherlens-report.md"'})
                else:
                    payload = to_json_report(report).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, payload, "application/json; charset=utf-8",
                                     {"Content-Disposition": 'attachment; filename="cipherlens-report.json"'})
                return

            if path == "/api/history/clear":
                deleted = self.server.history_db.clear_history()
                self._send_json(HTTPStatus.OK, {"deleted": deleted})
                return

            if path == "/api/lab/entropy":
                text = str(body.get("text", ""))
                self._send_json(HTTPStatus.OK, analyze_string_entropy(text))
                return

            if path == "/api/lab/jwt":
                token = str(body.get("token", ""))
                self._send_json(HTTPStatus.OK, inspect_jwt(token))
                return

            if path == "/api/lab/crypto":
                mode = str(body.get("mode", "hash"))
                if mode == "generate":
                    length = int(body.get("length", 32))
                    self._send_json(HTTPStatus.OK, generate_secure_credentials(length))
                else:
                    text = str(body.get("text", ""))
                    hmac_key = str(body.get("hmac_key", ""))
                    self._send_json(HTTPStatus.OK, compute_hashes(text, hmac_key=hmac_key))
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API route: {path}"})
        except FileNotFoundError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Server error: {exc}"})


def start_server(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("For security, CipherLens Studio binds strictly to localhost (127.0.0.1).")

    srv = StudioServer((host, port))
    url = f"http://{host}:{srv.server_port}"
    print(f"CipherLens Security Studio running at {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CipherLens Security Studio...")
    finally:
        srv.server_close()


if __name__ == "__main__":
    start_server()
