"""Comprehensive 24-test automated verification suite for CipherLens Security Studio."""

from __future__ import annotations

import hashlib
import hmac
import html.parser
import json
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cipherlens
from engine.crypto_lab import compute_hashes, generate_secure_credentials, inspect_jwt
from engine.entropy import (
    analyze_string_entropy,
    is_likely_false_positive,
    is_suspicious_high_entropy,
    mask_secret,
    shannon_entropy,
)
from engine.history import ScanHistoryDB
from engine.reporters import to_html_report, to_json_report, to_markdown_report, to_sarif_report
from engine.scanner import scan_path, scan_snippet
from server import StudioServer


class _IdCollector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k == "id" and v:
                self.ids.add(v)


class TestCipherLensEngine(unittest.TestCase):
    def test_01_shannon_entropy_math(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0, places=3)
        self.assertGreater(shannon_entropy("v9K2mQ8xR4pL7nZ1cW6jB3tF5yH0dG9s"), 4.2)

    def test_02_entropy_false_positive_filtering(self):
        self.assertTrue(is_likely_false_positive("550e8400-e29b-41d4-a716-446655440000"))
        self.assertTrue(is_likely_false_positive("your_example_api_key_here_12345"))
        self.assertTrue(is_likely_false_positive("https://api.example.com/v1/resource"))
        self.assertFalse(is_suspicious_high_entropy("aaaaaaaaaaaaaaaaaaaaaaaa", has_secret_context=True))
        self.assertTrue(is_suspicious_high_entropy("v9K2mQ8xR4pL7nZ1cW6jB3tF5yH0dG9s", has_secret_context=True))

    def test_03_secret_masking_never_leaks_full_value(self):
        raw = "AKIAIOSFODNN7EXAMPLE99"
        masked = mask_secret(raw)
        self.assertNotIn("FODNN7EXAM", masked)
        self.assertTrue(masked.startswith("AKIA"))
        self.assertIn("*", masked)

    def test_04_secret_signatures_detection_and_redaction(self):
        code = "\n".join([
            'AWS_KEY = "AKIAIOSFODNN7DEMOKEY"',
            'GH_TOK = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"',
            'DB = "postgresql://user:SuperSecretPass9@db.local:5432/app"',
            '-----BEGIN RSA PRIVATE KEY-----',
        ])
        report = scan_snippet(code, "secrets.py")
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertTrue({"CL-SEC-001", "CL-SEC-002", "CL-SEC-006", "CL-SEC-007"}.issubset(rule_ids))
        serialized = json.dumps(report)
        self.assertNotIn("SuperSecretPass9", serialized)
        self.assertNotIn("1234567890abcdefghijklmnopqrstuvwxyz", serialized)

    def test_05_sast_injection_xss_crypto_rules(self):
        code = "\n".join([
            'cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
            'subprocess.run("ls " + user_dir, shell=True)',
            'pickle.loads(untrusted_bytes)',
            'hashlib.md5(pw.encode()).hexdigest()',
            'requests.get(url, verify=False)',
        ])
        report = scan_snippet(code, "vuln.py")
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertTrue({"CL-INJ-001", "CL-INJ-002", "CL-INJ-004", "CL-CRY-001", "CL-CFG-001"}.issubset(rule_ids))

    def test_06_javascript_xss_prototype_pollution_and_eval(self):
        code = "\n".join([
            'el.innerHTML = req.query.html;',
            'obj["__proto__"].polluted = true;',
            'const res = eval(req.body.formula);',
            'fs.readFileSync("/data/" + req.params.name);',
        ])
        report = scan_snippet(code, "routes.js")
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertTrue({"CL-XSS-001", "CL-XSS-002", "CL-INJ-003", "CL-INJ-005"}.issubset(rule_ids))

    def test_07_context_aware_entropy_secret_hunter(self):
        code = 'ENCRYPTION_KEY = "x8K4mP9qW2vN7zR1bT6cF3yJ5hL0dG8s"\n'
        report = scan_snippet(code, "config.py", enable_entropy=True)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("CL-ENT-001", rule_ids)

    def test_08_inline_suppression_honored(self):
        code = "\n".join([
            'digest = hashlib.md5(b"cache").hexdigest()  # cipherlens-ignore: CL-CRY-001',
            '# cipherlens-ignore',
            'res = eval("1 + 1")',
        ])
        report = scan_snippet(code, "suppressed.py")
        self.assertEqual(report["summary"]["total_findings"], 0)
        self.assertEqual(report["summary"]["score"], 100)
        self.assertEqual(report["summary"]["grade"], "A+")

    def test_09_demo_target_full_directory_scan(self):
        report = scan_path(ROOT / "demo_target")
        self.assertGreaterEqual(report["summary"]["files_scanned"], 4)
        self.assertGreaterEqual(report["summary"]["total_findings"], 14)
        self.assertLess(report["summary"]["score"], 40)
        sha1_hits = [
            f for f in report["findings"]
            if f["file"] == "auth_service.py" and "sha1" in f["match_preview"].lower()
        ]
        self.assertEqual(len(sha1_hits), 0)

    def test_10_binary_files_and_ignore_patterns_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / ".cipherlensignore").write_text("ignored_dir/*\n*.skip.js\n", encoding="utf-8")
            (tdir / "ignored_dir").mkdir()
            (tdir / "ignored_dir" / "bad.js").write_text('eval(userInput);', encoding="utf-8")
            (tdir / "secret.skip.js").write_text('const k = "AKIAIOSFODNN7DEMOKEY";', encoding="utf-8")
            (tdir / "binary.dat").write_bytes(b"\x00\x01\x02AKIAIOSFODNN7DEMOKEY\x00")
            (tdir / "clean.py").write_text('def add(a, b):\n    return a + b\n', encoding="utf-8")

            report = scan_path(tdir)
            self.assertEqual(report["summary"]["files_scanned"], 1)
            self.assertEqual(report["summary"]["total_findings"], 0)
            self.assertGreaterEqual(report["summary"]["skipped_files"], 2)

    def test_11_sarif_2_1_0_schema_compliance(self):
        report = scan_path(ROOT / "demo_target")
        sarif = json.loads(to_sarif_report(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "CipherLens Security Studio")
        self.assertEqual(len(run["results"]), report["summary"]["total_findings"])
        first = run["results"][0]
        self.assertIn("ruleId", first)
        self.assertIn("locations", first)
        self.assertIn("fingerprints", first)

    def test_12_html_report_strict_xss_escaping(self):
        malicious_code = 'el.innerHTML = "<script>alert(\'XSS_PWNED\')</script>";'
        report = scan_snippet(malicious_code, "evil<script>.js")
        rendered = to_html_report(report)
        self.assertNotIn("<script>alert(", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_13_markdown_and_json_reporters(self):
        report = scan_path(ROOT / "demo_target")
        md = to_markdown_report(report)
        self.assertIn("# CipherLens Security Audit Report", md)
        self.assertIn("## Severity Breakdown", md)
        parsed = json.loads(to_json_report(report))
        self.assertEqual(parsed["summary"]["total_findings"], report["summary"]["total_findings"])

    def test_14_sqlite_history_and_drift_tracking(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ScanHistoryDB(Path(tmp) / "hist.db")
            r1 = scan_snippet('eval(x)\nhashlib.md5(b"a")', "app.py")
            rec1 = db.record_scan(r1)
            self.assertFalse(rec1["drift"]["has_previous"])

            r2 = scan_snippet('hashlib.md5(b"a")', "app.py")
            rec2 = db.record_scan(r2)
            self.assertTrue(rec2["drift"]["has_previous"])
            self.assertGreater(rec2["drift"]["score_delta"], 0)
            self.assertEqual(rec2["drift"]["resolved_findings"], 1)
            self.assertEqual(len(db.list_scans()), 2)
            self.assertEqual(db.clear_history(), 2)
            self.assertEqual(len(db.list_scans()), 0)

    def test_15_jwt_inspector_detects_alg_none_and_sensitive_claims(self):
        unsafe_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiI0MiIsInBhc3N3b3JkIjoic2VjcmV0In0."
        res = inspect_jwt(unsafe_jwt)
        self.assertEqual(res["status"], "CRITICAL")
        issues = " ".join(w["issue"].lower() for w in res["warnings"])
        self.assertIn("none", issues)
        self.assertIn("empty", issues)
        self.assertIn("password", issues)
        with self.assertRaises(ValueError):
            inspect_jwt("not.a.valid.jwt.string")

    def test_16_crypto_hashes_hmac_and_keygen(self):
        res = compute_hashes("hello", hmac_key="secret")
        self.assertEqual(res["sha256"], hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(res["hmac_sha256"], hmac.new(b"secret", b"hello", hashlib.sha256).hexdigest())
        creds1 = generate_secure_credentials(32)
        creds2 = generate_secure_credentials(32)
        self.assertNotEqual(creds1["api_key_urlsafe"], creds2["api_key_urlsafe"])
        self.assertEqual(len(creds1["hex_256bit_secret"]), 64)
        self.assertEqual(len(creds1["strong_password"]), 32)

    def test_17_entropy_lab_report_structure(self):
        weak = analyze_string_entropy("123456")
        strong = analyze_string_entropy("X9!kP2@mV7#qL4$zR8&wN3*cF6^yJ1+b")
        self.assertEqual(weak["strength"], "Critical / Weak")
        self.assertIn(strong["strength"], ("Very Strong", "Cryptographic Grade"))
        self.assertGreater(strong["total_entropy_bits"], 120)

    def test_18_cli_fail_on_exit_code_and_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "out.json"
            rc_fail = cipherlens.main(["scan", str(ROOT / "demo_target"), "--no-history", "--format", "json", "-o", str(out_json), "--fail-on", "high"])
            self.assertEqual(rc_fail, 2)
            self.assertTrue(out_json.is_file())

            clean = Path(tmp) / "ok.py"
            clean.write_text("print('hello world')\n", encoding="utf-8")
            rc_ok = cipherlens.main(["scan", str(clean), "--no-history", "--format", "json", "-o", str(out_json), "--fail-on", "low"])
            self.assertEqual(rc_ok, 0)


class TestCipherLensHTTPServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.srv = StudioServer(("127.0.0.1", 0), db_path=Path(cls._tmp.name) / "test.db")
        cls.srv.quiet = True
        cls.port = cls.srv.server_port
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls._tmp.cleanup()

    def _req(self, path: str, method: str = "GET", body=None, token: str | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["X-CipherLens-Token"] = token
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read()

    def test_19_security_headers_and_csrf_token_injection(self):
        status, headers, raw = self._req("/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("script-src 'self'", headers.get("Content-Security-Policy", ""))
        html_str = raw.decode("utf-8")
        self.assertIn(self.srv.session_token, html_str)
        self.assertNotIn("__CIPHERLENS_TOKEN__", html_str)

    def test_20_http_path_traversal_blocked(self):
        status1, _, _ = self._req("/../server.py")
        status2, _, _ = self._req("/../../etc/passwd")
        self.assertEqual(status1, 403)
        self.assertEqual(status2, 403)

    def test_21_csrf_protection_enforced_on_post(self):
        status_no_tok, _, _ = self._req("/api/scan/demo", method="POST", body={})
        status_bad_tok, _, _ = self._req("/api/scan/demo", method="POST", body={}, token="wrong_token")
        self.assertEqual(status_no_tok, 403)
        self.assertEqual(status_bad_tok, 403)

    def test_22_full_api_workflow_demo_export_labs_history(self):
        tok = self.srv.session_token
        st, _, raw = self._req("/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["status"], "ok")

        st, _, raw = self._req("/api/rules")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(json.loads(raw)["rules"]), 25)

        st, _, raw = self._req("/api/scan/demo", method="POST", body={"enable_entropy": True}, token=tok)
        self.assertEqual(st, 200)
        report = json.loads(raw)
        self.assertGreaterEqual(report["summary"]["total_findings"], 14)

        for fmt in ("sarif", "html", "md", "json"):
            st, _, exp_raw = self._req("/api/export", method="POST", body={"format": fmt}, token=tok)
            self.assertEqual(st, 200)
            self.assertGreater(len(exp_raw), 100)

        st, _, raw = self._req("/api/scan/snippet", method="POST", body={"code": "eval(x)", "filename": "a.js"}, token=tok)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["summary"]["total_findings"], 1)

        st, _, raw = self._req("/api/lab/entropy", method="POST", body={"text": "CorrectHorseBatteryStaple99!"}, token=tok)
        self.assertEqual(st, 200)
        self.assertGreater(json.loads(raw)["total_entropy_bits"], 80)

        st, _, raw = self._req("/api/lab/crypto", method="POST", body={"mode": "generate", "length": 32}, token=tok)
        self.assertEqual(st, 200)
        self.assertIn("api_key_urlsafe", json.loads(raw))

        st, _, raw = self._req("/api/history")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(len(json.loads(raw)["scans"]), 1)
        st, _, _ = self._req("/api/history/clear", method="POST", body={}, token=tok)
        self.assertEqual(st, 200)

    def test_23_frontend_dom_ids_routes_and_zero_innerhtml(self):
        html_text = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        js_text = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
        srv_text = (ROOT / "server.py").read_text(encoding="utf-8")

        collector = _IdCollector()
        collector.feed(html_text)

        referenced_ids = set(re.findall(r'\bel\(\s*["\']([^"\']+)["\']\s*\)', js_text))
        missing_ids = referenced_ids - collector.ids
        self.assertEqual(missing_ids, set(), f"Missing HTML IDs referenced in app.js: {missing_ids}")

        js_routes = set(re.findall(r'["\'](/api/[a-zA-Z0-9_/-]+)["\']', js_text))
        for route in js_routes:
            self.assertIn(f'"{route}"', srv_text, f"API route {route} missing from server.py")

        self.assertNotIn(".innerHTML", js_text)
        self.assertNotIn("eval(", js_text)

        self.assertEqual(js_text.count("{"), js_text.count("}"))
        self.assertEqual(js_text.count("("), js_text.count(")"))
        self.assertEqual(js_text.count("["), js_text.count("]"))

    def test_24_dogfood_self_audit_scores_100(self):
        report = scan_path(ROOT)
        self.assertEqual(
            report["summary"]["total_findings"],
            0,
            f"Self-audit found unexpected issues: {json.dumps(report['findings'], indent=2)}",
        )
        self.assertEqual(report["summary"]["score"], 100)
        self.assertEqual(report["summary"]["grade"], "A+")


if __name__ == "__main__":
    unittest.main(verbosity=2)
