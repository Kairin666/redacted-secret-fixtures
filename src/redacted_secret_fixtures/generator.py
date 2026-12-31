"""Deterministic synthetic credential generator and safe text redactor."""

from __future__ import annotations

import hashlib
import random
import re
from typing import Any

# All prefixes are intentionally synthetic/non-routable so fixtures never trigger
# real-world secret leaks or GitHub push protection.
SYNTHETIC_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("synthetic_cloud_key", re.compile(r"DEMO_KEY_[A-Z0-9]{16}")),
    ("synthetic_api_token", re.compile(r"TEST_TOK_[a-zA-Z0-9]{24}")),
    ("synthetic_db_uri", re.compile(r"postgres://demo_user:[a-zA-Z0-9_]+@127\.0\.0\.1:5432/testdb")),
    ("synthetic_bearer", re.compile(r"SYNTH_BEARER_[A-Za-z0-9_-]{20}")),
]


def redact_value(value: str, head: int = 4, tail: int = 2) -> str:
    """Mask the middle of a candidate string while preserving minimal hint chars."""
    s = str(value)
    if len(s) <= head + tail:
        return "*" * len(s)
    return f"{s[:head]}{'*' * min(12, len(s) - head - tail)}{s[-tail:]}"


def sha256_fingerprint(value: str, length: int = 16) -> str:
    """Return a truncated SHA-256 fingerprint for deduplicating findings without raw values."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:length]


def generate_fixtures(count: int = 8, seed: int = 42, include_benign: bool = True) -> list[dict[str, Any]]:
    """Generate deterministic, guaranteed-fake credential test records."""
    rng = random.Random(seed)
    upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

    def pick(chars: str, k: int) -> str:
        return "".join(rng.choice(chars) for _ in range(k))

    records: list[dict[str, Any]] = []
    for i in range(1, count + 1):
        kind_idx = (i - 1) % 4
        if kind_idx == 0:
            raw = f"DEMO_KEY_{pick(upper, 16)}"
            kind = "synthetic_cloud_key"
            env_name = f"DEMO_CLOUD_KEY_{i}"
        elif kind_idx == 1:
            raw = f"TEST_TOK_{pick(alnum, 24)}"
            kind = "synthetic_api_token"
            env_name = f"DEMO_API_TOKEN_{i}"
        elif kind_idx == 2:
            raw = f"postgres://demo_user:fake_pass_{pick(alnum, 8)}@127.0.0.1:5432/testdb"
            kind = "synthetic_db_uri"
            env_name = f"DEMO_DATABASE_URL_{i}"
        else:
            raw = f"SYNTH_BEARER_{pick(alnum, 20)}"
            kind = "synthetic_bearer"
            env_name = f"DEMO_AUTH_BEARER_{i}"

        records.append(
            {
                "id": f"fx-{i:03d}",
                "kind": kind,
                "env_var": env_name,
                "synthetic": True,
                "raw_sample": raw,
                "redacted": redact_value(raw),
                "fingerprint": sha256_fingerprint(raw),
                "expected_match": True,
            }
        )

    if include_benign:
        records.append(
            {
                "id": f"fx-{count + 1:03d}",
                "kind": "benign_placeholder",
                "env_var": "EXAMPLE_SETTING",
                "synthetic": True,
                "raw_sample": "REPLACE_ME_IN_LOCAL_ENV",
                "redacted": "REPLACE_ME_IN_LOCAL_ENV",
                "fingerprint": sha256_fingerprint("REPLACE_ME_IN_LOCAL_ENV"),
                "expected_match": False,
            }
        )
    return records


def redact_text(text: str) -> tuple[str, list[dict[str, str]]]:
    """Find and redact synthetic tokens in arbitrary text, returning findings metadata."""
    hits: list[dict[str, str]] = []
    redacted = text
    for kind, pattern in SYNTHETIC_RULES:
        for match in list(pattern.finditer(redacted)):
            raw = match.group(0)
            masked = redact_value(raw)
            hits.append({"kind": kind, "redacted": masked, "fingerprint": sha256_fingerprint(raw)})
            redacted = redacted.replace(raw, masked)
    return redacted, hits
