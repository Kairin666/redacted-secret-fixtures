"""Deterministic synthetic credential generator, entropy calculator, redactor, and scanner evaluator."""

from __future__ import annotations

import hashlib
import math
import random
import re
from collections import Counter
from typing import Any, Iterable

# Strictly synthetic / non-routable prefixes so fixtures never trigger
# real-world leaks or GitHub Push Protection.
SYNTHETIC_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("synthetic_cloud_key", re.compile(r"DEMO_KEY_[A-Z0-9]{16}")),
    ("synthetic_api_token", re.compile(r"TEST_TOK_[a-zA-Z0-9]{24}")),
    ("synthetic_oauth_secret", re.compile(r"FAKE_OAUTH_[a-zA-Z0-9]{20}")),
    ("synthetic_webhook_hmac", re.compile(r"MOCK_WHSEC_[a-f0-9]{32}")),
    ("synthetic_db_postgres", re.compile(r"postgres://demo_user:[a-zA-Z0-9_]+@127\.0\.0\.1:5432/testdb")),
    ("synthetic_db_mysql", re.compile(r"mysql://demo_user:[a-zA-Z0-9_]+@127\.0\.0\.1:3306/testdb")),
    ("synthetic_db_redis", re.compile(r"redis://:[a-zA-Z0-9_]+@127\.0\.0\.1:6379/0")),
    ("synthetic_smtp_uri", re.compile(r"smtp://demo:[a-zA-Z0-9_]+@127\.0\.0\.1:2525")),
    ("synthetic_bearer", re.compile(r"SYNTH_BEARER_[A-Za-z0-9_-]{20}")),
    ("synthetic_jwt_unsigned", re.compile(r"DEMO_JWT_[A-Za-z0-9_-]{12}\.[A-Za-z0-9_-]{16}\.nosig")),
]


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    s = str(value)
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def redact_value(value: str, head: int = 4, tail: int = 2) -> str:
    """Mask the middle of a candidate string while preserving minimal hint chars."""
    s = str(value)
    if len(s) <= head + tail:
        return "*" * len(s)
    return f"{s[:head]}{'*' * min(12, len(s) - head - tail)}{s[-tail:]}"


def sha256_fingerprint(value: str, length: int = 16) -> str:
    """Return a truncated SHA-256 fingerprint for deduplicating findings without raw values."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:length]


def generate_fixtures(count: int = 10, seed: int = 42, include_benign: bool = True) -> list[dict[str, Any]]:
    """Generate deterministic, guaranteed-fake credential test records + benign lookalikes."""
    rng = random.Random(seed)
    upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    hexch = "0123456789abcdef"

    def pick(chars: str, k: int) -> str:
        return "".join(rng.choice(chars) for _ in range(k))

    records: list[dict[str, Any]] = []
    for i in range(1, count + 1):
        kind_idx = (i - 1) % 10
        specs = [
            ("synthetic_cloud_key", f"DEMO_CLOUD_KEY_{i}", f"DEMO_KEY_{pick(upper, 16)}"),
            ("synthetic_api_token", f"DEMO_API_TOKEN_{i}", f"TEST_TOK_{pick(alnum, 24)}"),
            ("synthetic_oauth_secret", f"DEMO_OAUTH_SECRET_{i}", f"FAKE_OAUTH_{pick(alnum, 20)}"),
            ("synthetic_webhook_hmac", f"DEMO_WEBHOOK_SECRET_{i}", f"MOCK_WHSEC_{pick(hexch, 32)}"),
            ("synthetic_db_postgres", f"DEMO_PG_URL_{i}", f"postgres://demo_user:fake_pass_{pick(alnum, 8)}@127.0.0.1:5432/testdb"),
            ("synthetic_db_mysql", f"DEMO_MYSQL_URL_{i}", f"mysql://demo_user:fake_pass_{pick(alnum, 8)}@127.0.0.1:3306/testdb"),
            ("synthetic_db_redis", f"DEMO_REDIS_URL_{i}", f"redis://:fake_pass_{pick(alnum, 8)}@127.0.0.1:6379/0"),
            ("synthetic_smtp_uri", f"DEMO_SMTP_URL_{i}", f"smtp://demo:fake_pass_{pick(alnum, 8)}@127.0.0.1:2525"),
            ("synthetic_bearer", f"DEMO_AUTH_BEARER_{i}", f"SYNTH_BEARER_{pick(alnum, 20)}"),
            ("synthetic_jwt_unsigned", f"DEMO_JWT_TOKEN_{i}", f"DEMO_JWT_{pick(alnum, 12)}.{pick(alnum, 16)}.nosig"),
        ]
        kind, env_name, raw = specs[kind_idx]
        records.append(
            {
                "id": f"fx-{i:03d}",
                "kind": kind,
                "env_var": env_name,
                "synthetic": True,
                "raw_sample": raw,
                "redacted": redact_value(raw),
                "entropy": shannon_entropy(raw),
                "fingerprint": sha256_fingerprint(raw),
                "expected_match": True,
            }
        )

    if include_benign:
        benign_samples = [
            ("benign_placeholder", "EXAMPLE_SETTING", "REPLACE_ME_IN_LOCAL_ENV"),
            ("benign_git_sha", "BUILD_COMMIT_SHA", pick(hexch, 40)),
            ("benign_uuid", "REQUEST_TRACE_ID", f"{pick(hexch, 8)}-{pick(hexch, 4)}-4{pick(hexch, 3)}-a{pick(hexch, 3)}-{pick(hexch, 12)}"),
        ]
        for offset, (kind, env_name, raw) in enumerate(benign_samples, start=1):
            records.append(
                {
                    "id": f"fx-{count + offset:03d}",
                    "kind": kind,
                    "env_var": env_name,
                    "synthetic": True,
                    "raw_sample": raw,
                    "redacted": raw,
                    "entropy": shannon_entropy(raw),
                    "fingerprint": sha256_fingerprint(raw),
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


def evaluate_scanner_hits(fixtures: list[dict[str, Any]], detected_ids: Iterable[str]) -> dict[str, Any]:
    """Score a secret scanner's detected fixture IDs against ground-truth labels."""
    det = set(detected_ids)
    tp = fp = fn = tn = 0
    for f in fixtures:
        truth = bool(f.get("expected_match"))
        pred = f["id"] in det
        if truth and pred:
            tp += 1
        elif not truth and pred:
            fp += 1
        elif truth and not pred:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
    }
