#!/usr/bin/env python3
"""Unit tests for Chapter 2 entropy & permission auditor."""
import unittest
from secret_audit import classify_mode, shannon_entropy


class TestSecretAudit(unittest.TestCase):
    def test_entropy_key_vs_text(self) -> None:
        low = shannon_entropy("staging_config_default")
        high = shannon_entropy(
            "mRd9!xK4qZ8vL2pW7#nB5tY1cF6jH0sG3aE"
        )
        self.assertLess(low, 3.8)
        self.assertGreater(high, 5.0)

    def test_permission_classifier(self) -> None:
        self.assertIn(
            "SUID_ROOT_REVIEW",
            classify_mode("/usr/local/bin/mrd-diag", 0o4755),
        )
        self.assertIn(
            "WORLD_READABLE_SECRET",
            classify_mode("/opt/app/db_creds.conf", 0o644),
        )
        self.assertEqual(
            [],
            classify_mode("/etc/ssh/sshd_config", 0o600),
        )


if __name__ == "__main__":
    unittest.main()
