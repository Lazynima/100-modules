# CipherLens Security Studio

> Zero-dependency local SAST vulnerability analyzer, Shannon entropy secret hunter, SQLite drift tracker, SARIF 2.1.0 CI/CD exporter, and interactive browser Security Workbench.

## Why CipherLens?
Most developer security scanners require Docker images, cloud accounts, or massive dependency trees. **CipherLens** runs 100% locally on standard Python 3 (zero `pip install`, zero `npm install`) with both a scriptable **CLI** and a hardened **Localhost Web Studio**.

## Core Capabilities
- **25+ High-Precision Secret & SAST Signatures (`engine/rules.py`)**
  - Detects leaked AWS, GitHub, Google/Gemini, OpenAI/Anthropic, Stripe, Slack/Discord tokens, PEM private keys, DB URIs with embedded passwords, and hardcoded JWT secrets—with automatic **middle-character redaction** so reports never re-leak raw secrets.
  - Multi-language SAST rules for SQL Injection, OS Command Injection (`shell=True` / `child_process.exec`), RCE (`eval` / `exec` / `pickle` / unsafe `yaml.load`), DOM XSS (`innerHTML`), Prototype Pollution (`__proto__`), Path Traversal, Weak Crypto (`md5` / `sha1` / `Math.random`), Disabled TLS Verification, and Permissive CORS.
- **Context-Aware Shannon Entropy Secret Hunter (`engine/entropy.py`)**
  - Catches *unrecognized* high-entropy secrets while automatically suppressing false positives (UUIDs, placeholders, URLs, camelCase/snake_case identifiers, lockfiles, and binary assets).
- **Inline Suppression & `.cipherlensignore`**
  - Supports glob exclusions via `.cipherlensignore` and line-level annotations (`# cipherlens-ignore` or `// cipherlens-ignore: CL-CRY-001`).
- **Security Posture Scoring & SQLite Drift Tracking (`engine/history.py`)**
  - Deterministic `0-100` score (`A+` to `F`), OWASP Top 10 & file hotspot breakdown, plus local SQLite history computing `+New`, `-Resolved`, and `Score Delta` across runs.
- **4 Export Formats (`engine/reporters.py`)**
  - **SARIF 2.1.0** (GitHub Code Scanning compatible), **Standalone XSS-Safe HTML**, **Markdown** (PR/Issue ready), and **JSON**.
- **Built-In Interactive Security Workbench (`web/` + `engine/crypto_lab.py`)**
  - **Live Snippet Auditor:** Paste code or PR diffs for sub-10ms local auditing.
  - **Entropy & CSPRNG Keygen Lab:** Live Shannon entropy, effective bits, offline GPU vs online crack-time estimates, character distribution chart, and OS-backed `secrets` credential generation.
  - **JWT & Crypto Inspector:** Decode JWTs locally and flag `alg: none`, empty signatures, missing `exp`, or cleartext secrets in claims, alongside live SHA-256 / SHA-512 / BLAKE2b / HMAC-SHA256 / Base64 / Hex tools.
- **Hardened Self-Security (`server.py`)**
  - Strictly localhost-bound (`127.0.0.1`), per-session CSRF token validation on all `POST` routes, canonical `Path.resolve()` path-traversal protection, strict `script-src 'self'` CSP, and 100% DOM-safe frontend rendering (zero `innerHTML`).

## Quick Start

### Option 1: One-Click Web Studio (Windows)
Double-click **`launch.bat`** — it starts the local server on `http://127.0.0.1:8765` and opens the Studio in your browser automatically.

### Option 2: CLI Usage (Windows / macOS / Linux)
```bash
# Launch the interactive Web Studio
python cipherlens.py serve --port 8765

# Scan the bundled intentionally-vulnerable demo microservice
python cipherlens.py demo

# Scan any local project folder (and fail CI if HIGH/CRITICAL issues exist)
python cipherlens.py scan /path/to/your/repo --fail-on high

# Export SARIF 2.1.0 or standalone HTML report
python cipherlens.py scan /path/to/your/repo --format sarif -o report.sarif
python cipherlens.py scan /path/to/your/repo --format html -o audit.html

# CLI Workbench Utilities
python cipherlens.py entropy "MySuperRandomToken_9xK2mQ8!"
python cipherlens.py keygen --length 32
python cipherlens.py jwt "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyIn0."
python cipherlens.py history
```

## Run the Automated Verification Suite
```bash
python -m unittest discover -s tests -v
```
