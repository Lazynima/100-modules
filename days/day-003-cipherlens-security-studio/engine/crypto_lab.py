"""Cryptographic utilities for the built-in Security Workbench: JWT Inspector, Hash/HMAC Lab, Key Generator."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import string
import time
import uuid
from typing import Dict, Any, List


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def inspect_jwt(token: str) -> Dict[str, Any]:
    """Decode a JWT without executing anything and audit common security pitfalls."""
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT structure: expected 3 dot-separated segments (header.payload.signature).")

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Failed to Base64URL/JSON decode JWT segments: {exc}") from exc

    warnings: List[Dict[str, str]] = []
    alg = str(header.get("alg", "")).strip()

    if not alg or alg.lower() == "none":
        warnings.append({
            "severity": "CRITICAL",
            "issue": "Unsecured JWT algorithm ('none' or missing)",
            "advice": "Never accept 'none' algorithm tokens; enforce an explicit server-side allowlist such as HS256 or EdDSA."
        })
    elif alg.upper() in ("HS256", "HS384", "HS512"):
        warnings.append({
            "severity": "LOW",
            "issue": f"Symmetric HMAC algorithm ({alg})",
            "advice": "Ensure the shared signing secret has >= 256 bits of entropy and never leaks to client code."
        })

    if not parts[2]:
        warnings.append({
            "severity": "CRITICAL",
            "issue": "Empty JWT signature segment",
            "advice": "This token is unsigned and trivially forgeable."
        })

    now = int(time.time())
    exp = payload.get("exp")
    if exp is None:
        warnings.append({
            "severity": "MEDIUM",
            "issue": "Missing expiration claim ('exp')",
            "advice": "Tokens without 'exp' remain valid indefinitely if leaked. Set short access-token TTLs (e.g. 15 min)."
        })
    elif isinstance(exp, (int, float)):
        if exp < now:
            warnings.append({
                "severity": "LOW",
                "issue": f"Token expired {now - int(exp)} seconds ago",
                "advice": "Verify servers strictly reject expired 'exp' claims."
            })
        elif exp - now > 86400 * 30:
            warnings.append({
                "severity": "MEDIUM",
                "issue": "Long-lived token (>30 days until expiration)",
                "advice": "Prefer short-lived access tokens paired with rotating refresh tokens."
            })

    sensitive_keys = {"password", "passwd", "secret", "ssn", "credit_card", "cvv", "private_key", "api_key"}
    found_sensitive = [k for k in payload.keys() if str(k).lower() in sensitive_keys]
    if found_sensitive:
        warnings.append({
            "severity": "HIGH",
            "issue": f"Sensitive field(s) stored in cleartext JWT payload: {', '.join(found_sensitive)}",
            "advice": "JWT payloads are Base64URL-encoded, NOT encrypted. Never place secrets or passwords inside JWT claims."
        })

    return {
        "header": header,
        "payload": payload,
        "signature_preview": parts[2][:16] + ("..." if len(parts[2]) > 16 else ""),
        "signature_length": len(parts[2]),
        "warnings": warnings,
        "status": "CRITICAL" if any(w["severity"] == "CRITICAL" for w in warnings)
        else "WARN" if warnings else "CLEAN",
    }


def compute_hashes(text: str, hmac_key: str = "") -> Dict[str, str]:
    """Compute modern cryptographic digests and optional HMAC-SHA256."""
    raw = text.encode("utf-8")
    result = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
        "blake2b": hashlib.blake2b(raw, digest_size=32).hexdigest(),
        "base64": base64.b64encode(raw).decode("ascii"),
        "base64url": base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
        "hex": raw.hex(),
    }
    if hmac_key:
        result["hmac_sha256"] = hmac.new(hmac_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return result


def generate_secure_credentials(length: int = 32) -> Dict[str, str]:
    """Generate cryptographically secure keys, tokens, passwords, and UUIDv4."""
    clamped = max(16, min(128, int(length)))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    pwd_chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*-_=+"),
    ] + [secrets.choice(alphabet) for _ in range(clamped - 4)]
    secrets.SystemRandom().shuffle(pwd_chars)

    return {
        "api_key_urlsafe": secrets.token_urlsafe(clamped),
        "hex_256bit_secret": secrets.token_hex(32),
        "strong_password": "".join(pwd_chars),
        "uuid_v4": str(uuid.uuid4()),
    }
