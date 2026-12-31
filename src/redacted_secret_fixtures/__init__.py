"""redacted-secret-fixtures public API (v0.2.0)."""

from .generator import (
    SYNTHETIC_RULES,
    evaluate_scanner_hits,
    generate_fixtures,
    redact_text,
    redact_value,
    sha256_fingerprint,
    shannon_entropy,
)

__all__ = [
    "SYNTHETIC_RULES",
    "evaluate_scanner_hits",
    "generate_fixtures",
    "redact_text",
    "redact_value",
    "sha256_fingerprint",
    "shannon_entropy",
]
__version__ = "0.3.0"
