"""Shannon entropy calculation, secret candidate classification, and false-positive filtering."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, Any, Tuple

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
URL_PATH_RE = re.compile(r"^(https?://|/|\./|\.\./)")
CAMEL_OR_SNAKE_IDENT_RE = re.compile(r"^[a-z]+([A-Z][a-z]+){2,}$|^[a-z]+(_[a-z]+){2,}$")

PLACEHOLDER_TOKENS = (
    "example", "sample", "placeholder", "changeme", "your_", "your-",
    "replace_me", "insert_", "dummy", "test_key", "fake_", "xxxx",
    "00000000", "12345678", "abcdef", "not_a_real", "redacted",
    "localhost", "todo", "fixme",
)

SECRET_VAR_HINT_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|"
    r"private[_-]?key|client[_-]?secret|bearer|passwd|password|jwt[_-]?secret|"
    r"signing[_-]?key|encryption[_-]?key|webhook[_-]?secret|db[_-]?pass(?:word)?|"
    r"session[_-]?secret|master[_-]?key|credential)\b"
)


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_charset_pool(data: str) -> Tuple[int, str]:
    """Estimate character set pool size and label for brute-force strength math."""
    has_lower = any("a" <= c <= "z" for c in data)
    has_upper = any("A" <= c <= "Z" for c in data)
    has_digit = any("0" <= c <= "9" for c in data)
    has_symbol = any(not c.isalnum() for c in data)

    if HEX_RE.match(data):
        return 16, "Hexadecimal"
    pool = 0
    parts = []
    if has_lower:
        pool += 26
        parts.append("lower")
    if has_upper:
        pool += 26
        parts.append("upper")
    if has_digit:
        pool += 10
        parts.append("digits")
    if has_symbol:
        pool += 32
        parts.append("symbols")
    return max(pool, 1), " + ".join(parts) or "empty"


def format_crack_time(seconds: float) -> str:
    """Convert raw brute-force seconds into a human-readable duration."""
    if seconds < 0.001:
        return "Instant (<1 ms)"
    if seconds < 1:
        return f"{seconds * 1000:.0f} milliseconds"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365.25:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1e3:
        return f"{years:.1f} years"
    if years < 1e6:
        return f"{years / 1e3:.1f} thousand years"
    if years < 1e9:
        return f"{years / 1e6:.1f} million years"
    if years < 1e12:
        return f"{years / 1e9:.1f} billion years"
    return "Centuries beyond universe age (>1T years)"


def analyze_string_entropy(data: str) -> Dict[str, Any]:
    """Full entropy, charset, strength grade, and character frequency report for the Entropy Lab."""
    if not data:
        return {
            "length": 0,
            "shannon_entropy": 0.0,
            "total_entropy_bits": 0.0,
            "pool_size": 0,
            "charset_label": "empty",
            "strength": "Empty",
            "crack_time_offline_gpu": "Instant",
            "crack_time_online_throttled": "Instant",
            "unique_chars": 0,
            "top_frequencies": [],
            "is_high_entropy_secret_like": False,
        }

    h = shannon_entropy(data)
    pool, charset_label = detect_charset_pool(data)
    theoretical_bits = round(len(data) * math.log2(pool), 2) if pool > 1 else 0.0
    shannon_total_bits = round(h * len(data), 2)
    effective_bits = round(min(theoretical_bits, shannon_total_bits * 1.15), 2)

    try:
        keyspace = 2.0 ** min(effective_bits, 256.0)
    except OverflowError:
        keyspace = float("inf")

    offline_sec = (keyspace / 2.0) / 1e10
    online_sec = (keyspace / 2.0) / 100.0

    if effective_bits < 35:
        strength = "Critical / Weak"
    elif effective_bits < 55:
        strength = "Fair"
    elif effective_bits < 80:
        strength = "Strong"
    elif effective_bits < 120:
        strength = "Very Strong"
    else:
        strength = "Cryptographic Grade"

    counts = Counter(data)
    top_freq = [
        {"char": ch, "count": cnt, "pct": round((cnt / len(data)) * 100, 1)}
        for ch, cnt in counts.most_common(12)
    ]

    return {
        "length": len(data),
        "shannon_entropy": h,
        "total_entropy_bits": effective_bits,
        "pool_size": pool,
        "charset_label": charset_label,
        "strength": strength,
        "crack_time_offline_gpu": format_crack_time(offline_sec),
        "crack_time_online_throttled": format_crack_time(online_sec),
        "unique_chars": len(counts),
        "top_frequencies": top_freq,
        "is_high_entropy_secret_like": is_suspicious_high_entropy(data, has_secret_context=True),
    }


def is_likely_false_positive(candidate: str) -> bool:
    """Filter out common non-secret high-entropy strings (UUIDs, URLs, placeholders, identifiers)."""
    low = candidate.lower()
    if any(tok in low for tok in PLACEHOLDER_TOKENS):
        return True
    if UUID_RE.match(candidate):
        return True
    if URL_PATH_RE.match(candidate):
        return True
    if CAMEL_OR_SNAKE_IDENT_RE.match(candidate):
        return True
    if " " in candidate or "\t" in candidate:
        return True
    if len(set(candidate)) <= 4:
        return True
    if candidate.isalpha() and len(candidate) < 28:
        return True
    return False


def is_suspicious_high_entropy(candidate: str, has_secret_context: bool = False) -> bool:
    """Determine if a literal string looks like an unknown secret/API key."""
    if len(candidate) < 16 or len(candidate) > 256:
        return False
    if is_likely_false_positive(candidate):
        return False
    if not BASE64_RE.match(candidate):
        return False

    h = shannon_entropy(candidate)
    if HEX_RE.match(candidate):
        if len(candidate) in (32, 40, 64) and not has_secret_context:
            return False
        return len(candidate) >= 24 and h >= 3.3 and has_secret_context

    has_digit = any(c.isdigit() for c in candidate)
    has_alpha = any(c.isalpha() for c in candidate)
    if not (has_digit and has_alpha):
        return False

    if has_secret_context:
        return h >= 3.7 and len(candidate) >= 16
    return h >= 4.4 and len(candidate) >= 28


def mask_secret(secret: str) -> str:
    """Redact middle characters of a detected secret so reports never leak raw credentials."""
    if not secret:
        return ""
    n = len(secret)
    if n <= 8:
        return secret[:2] + "*" * max(2, n - 2)
    visible_start = min(4, n // 4)
    visible_end = min(4, n // 4)
    hidden = min(12, max(4, n - visible_start - visible_end))
    return f"{secret[:visible_start]}{'*' * hidden}{secret[-visible_end:]}"
