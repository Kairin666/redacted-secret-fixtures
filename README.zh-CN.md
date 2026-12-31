<p align="center">
  <img src="assets/banner.svg" alt="redacted-secret-fixtures" width="100%">
</p>

# redacted-secret-fixtures（简体中文文档）

零真实密钥的 **合成凭据测试夹具生成器**、**日志脱敏工具**、**Shannon 熵计算** 与 **扫描器误报率（FPR）评估库**。

[English README](README.md) · [路线图](ROADMAP.md) · [贡献指南](CONTRIBUTING.md)

## 解决什么痛点？

测试敏感信息扫描器或安全前端界面时，使用真实密钥有泄漏风险，还会触发 GitHub Push Protection；只用 `password123` 又测不出对 Git Commit SHA、UUID 等高熵良性字符串的误报率。

本工具提供：
- **10 类合成凭据**（明确使用 `DEMO_KEY_` / `TEST_TOK_` / `FAKE_OAUTH_` / `MOCK_WHSEC_` / `SYNTH_BEARER_` 等安全前缀，固定随机种子可复现）
- **3 类良性高熵干扰项**（占位符、40 位 Git SHA、UUID v4）
- **脱敏掩码 + SHA-256 指纹 + Shannon 熵 + `evaluate_scanner_hits()`（Precision / Recall / F1 / FPR）**

```bash
pip install -e .
secret-fixtures generate --count 10 --seed 42 --no-raw
secret-fixtures generate --count 10 --format log --out test.log
secret-fixtures redact test.log --out cleaned.log
```

## 开源许可

MIT
