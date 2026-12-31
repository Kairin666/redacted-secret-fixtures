import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from redacted_secret_fixtures import (
    evaluate_scanner_hits,
    generate_fixtures,
    redact_text,
    redact_value,
    sha256_fingerprint,
    shannon_entropy,
)


class SecretFixturesTest(unittest.TestCase):
    def test_deterministic_10_types_plus_benign(self):
        a = generate_fixtures(count=10, seed=123)
        b = generate_fixtures(count=10, seed=123)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 13)  # 10 synthetic + 3 benign lookalikes
        self.assertEqual(sum(1 for r in a if r["expected_match"]), 10)
        self.assertEqual(sum(1 for r in a if not r["expected_match"]), 3)

    def test_entropy_redact_and_fingerprint(self):
        sample = "DEMO_KEY_ABCD1234EFGH5678"
        self.assertGreater(shannon_entropy(sample), 3.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        masked = redact_value(sample)
        self.assertTrue(masked.startswith("DEMO"))
        self.assertIn("*", masked)
        self.assertEqual(len(sha256_fingerprint(sample)), 16)

    def test_redact_text_all_10(self):
        rows = generate_fixtures(count=10, seed=7, include_benign=False)
        log = "\n".join(f"{r['env_var']}={r['raw_sample']}" for r in rows)
        cleaned, hits = redact_text(log)
        self.assertEqual(len(hits), 10)
        for r in rows:
            self.assertNotIn(r["raw_sample"], cleaned)

    def test_evaluate_scanner_hits(self):
        rows = generate_fixtures(count=4, seed=9, include_benign=True)
        detected = [r["id"] for r in rows if r["expected_match"]]
        score = evaluate_scanner_hits(rows, detected)
        self.assertEqual((score["precision"], score["recall"], score["f1"], score["false_positive_rate"]), (1.0, 1.0, 1.0, 0.0))


if __name__ == "__main__":
    unittest.main()
