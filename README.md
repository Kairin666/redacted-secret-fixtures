<p align="center">
  <img src="assets/banner.svg" alt="redacted-secret-fixtures banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Kairin666/redacted-secret-fixtures/actions/workflows/ci.yml"><img src="https://github.com/Kairin666/redacted-secret-fixtures/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Kairin666/redacted-secret-fixtures/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-4f46e5.svg" alt="Release"></a>
  <img src="https://img.shields.io/badge/formats-10%20synthetic%20%2B%203%20benign-0f766e.svg" alt="Formats">
  <img src="https://img.shields.io/badge/real%20secrets-0-16a34a.svg" alt="Zero Real Secrets">
  <img src="https://img.shields.io/badge/dependencies-zero-2563eb.svg" alt="Zero Deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-slate.svg" alt="MIT"></a>
</p>

<p align="center">
  <b>Zero-real-secret synthetic credential generator, text redactor, Shannon entropy calculator, and scanner FPR benchmark library.</b><br>
  <a href="README.zh-CN.md">简体中文</a> · <a href="ROADMAP.md">Roadmap</a> · <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## Why This Exists

Testing secret scanners, log redactors, or security dashboards with real credentials — or even realistic vendor prefixes — risks accidental leaks and triggers **GitHub Secret Scanning Push Protection**. On the other hand, testing only with `"password123"` misses high-entropy false positives like Git commit SHAs and UUIDs.

`redacted-secret-fixtures` solves both with **100% synthetic, deterministic, push-protection-safe fixtures** paired with **benign high-entropy lookalikes** and a built-in **Precision / Recall / F1 / FPR evaluator**.

## Architecture

```mermaid
flowchart LR
    A["PRNG Seed"] --> B["10 Synthetic Credential Formats"]
    A --> C["3 Benign High-Entropy Lookalikes"]
    B & C --> D["Entropy + Redacted Mask + SHA-256 Fingerprint"]
    D --> E["JSON / .env / .log Fixtures"]
    E --> F["Your Secret Scanner"]
    F --> G["evaluate_scanner_hits() → P / R / F1 / FPR"]
```

## Quickstart

```bash
git clone https://github.com/Kairin666/redacted-secret-fixtures.git
cd redacted-secret-fixtures
pip install -e .

# Generate deterministic JSON fixtures (redacted-only export)
secret-fixtures generate --count 10 --seed 42 --no-raw

# Generate .env or log test files
secret-fixtures generate --count 10 --format env --out test.env
secret-fixtures generate --count 10 --format log --out test.log

# Redact synthetic tokens from a log file
secret-fixtures redact test.log --out cleaned.log
```

## Real Example Output

```json
[
  {
    "id": "fx-001",
    "kind": "synthetic_cloud_key",
    "env_var": "DEMO_CLOUD_KEY_1",
    "synthetic": true,
    "redacted": "DEMO************O6",
    "entropy": 4.1337,
    "fingerprint": "931143265d89b8cd",
    "expected_match": true
  },
  {
    "id": "fx-005",
    "kind": "benign_git_sha",
    "env_var": "BUILD_COMMIT_SHA",
    "synthetic": true,
    "redacted": "7853c1f76eb97706ca828bca0385813dbad3c681",
    "entropy": 3.7087,
    "fingerprint": "ca9b3c1caef7d37e",
    "expected_match": false
  }
]
```

## Python API

```python
from redacted_secret_fixtures import (
    generate_fixtures,
    redact_text,
    redact_value,
    sha256_fingerprint,
    shannon_entropy,
    evaluate_scanner_hits,
)

rows = generate_fixtures(count=10, seed=42, include_benign=True)
detected_ids = [r["id"] for r in rows if r["expected_match"]]
metrics = evaluate_scanner_hits(rows, detected_ids)
# {'tp': 10, 'fp': 0, 'fn': 0, 'tn': 3, 'precision': 1.0, 'recall': 1.0, 'f1': 1.0, 'false_positive_rate': 0.0}
```

## Supported Synthetic Formats (10 + 3 Benign)

- **Synthetic Credentials (`expected_match: true`):** `synthetic_cloud_key`, `synthetic_api_token`, `synthetic_oauth_secret`, `synthetic_webhook_hmac`, `synthetic_db_postgres`, `synthetic_db_mysql`, `synthetic_db_redis`, `synthetic_smtp_uri`, `synthetic_bearer`, `synthetic_jwt_unsigned`
- **Benign High-Entropy Lookalikes (`expected_match: false`):** `benign_placeholder`, `benign_git_sha`, `benign_uuid`

## Part of the Open Security & Agent Tooling Suite

**[trace-boundary-eval](https://github.com/Kairin666/trace-boundary-eval)** · **[ctf-compose-hardener](https://github.com/Kairin666/ctf-compose-hardener)** · **[sbom-license-gate](https://github.com/Kairin666/sbom-license-gate)** · **[ctf-workflow-spec](https://github.com/Kairin666/ctf-workflow-spec)** · **[semgrep-ctf-owasp2025](https://github.com/Kairin666/semgrep-ctf-owasp2025)** · **[redacted-secret-fixtures](https://github.com/Kairin666/redacted-secret-fixtures)**

## License

MIT — see [LICENSE](LICENSE).
