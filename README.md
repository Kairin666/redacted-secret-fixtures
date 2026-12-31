# redacted-secret-fixtures

[![CI](https://github.com/Kairin666/redacted-secret-fixtures/actions/workflows/ci.yml/badge.svg)](https://github.com/Kairin666/redacted-secret-fixtures/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-0f766e.svg)](https://www.python.org/)
[![Dependencies: None](https://img.shields.io/badge/dependencies-zero-2563eb.svg)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Zero-dependency generator of **guaranteed-fake synthetic credential fixtures** and a safe **text redaction + SHA-256 fingerprinting** library for testing secret scanners and security dashboards without ever touching real secrets or tripping push protection.

[中文文档](README.zh-CN.md)

## Quickstart

```bash
pip install -e .

# Generate deterministic JSON fixtures (redacted-only export)
secret-fixtures generate --count 8 --seed 42 --no-raw

# Generate .env or log test files
secret-fixtures generate --count 6 --format env --out test.env
secret-fixtures generate --count 6 --format log --out test.log

# Redact synthetic tokens from a log file
secret-fixtures redact test.log --out cleaned.log
```

## License

MIT — see [LICENSE](LICENSE).
