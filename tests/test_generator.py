import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from redacted_secret_fixtures import generate_fixtures, redact_text, redact_value, sha256_fingerprint


class SecretFixturesTest(unittest.TestCase):
    def test_deterministic_generation(self):
        a = generate_fixtures(count=4, seed=123)
        b = generate_fixtures(count=4, seed=123)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 5)  # 4 synthetic + 1 benign placeholder
        self.assertTrue(all(r["synthetic"] for r in a))

    def test_redact_and_fingerprint(self):
        sample = "DEMO_KEY_ABCD1234EFGH5678"
        masked = redact_value(sample)
        self.assertTrue(masked.startswith("DEMO"))
        self.assertIn("*", masked)
        self.assertNotEqual(masked, sample)
        self.assertEqual(len(sha256_fingerprint(sample)), 16)

    def test_redact_text(self):
        rows = generate_fixtures(count=2, seed=7, include_benign=False)
        log = f"auth={rows[0]['raw_sample']} tok={rows[1]['raw_sample']}"
        cleaned, hits = redact_text(log)
        self.assertEqual(len(hits), 2)
        self.assertNotIn(rows[0]["raw_sample"], cleaned)
        self.assertNotIn(rows[1]["raw_sample"], cleaned)


if __name__ == "__main__":
    unittest.main()
