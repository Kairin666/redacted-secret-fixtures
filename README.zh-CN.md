# redacted-secret-fixtures（中文文档）

零真实密钥的 **合成凭据测试夹具生成器** 与 **日志脱敏 + SHA-256 指纹工具库**，用于安全测试敏感信息扫描器与前端展示界面。

[English README](README.md)

```bash
pip install -e .
secret-fixtures generate --count 8 --seed 42 --no-raw
secret-fixtures generate --count 6 --format log --out test.log
secret-fixtures redact test.log --out cleaned.log
```

所有样本均使用明确的非真实合成前缀（`DEMO_KEY_` / `TEST_TOK_` / `SYNTH_BEARER_`），支持固定随机种子复现，不会触发 GitHub Push Protection。

## 开源许可

MIT
