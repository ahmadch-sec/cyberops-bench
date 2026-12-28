#!/usr/bin/env python3
"""Unit tests for Ch. 12 CVE backport & AWS IAM linter."""
import unittest
from iam_audit import audit_iam_policy, is_pkg_patched


class TestCloudAndCVE(unittest.TestCase):
    def test_ubuntu_usn_6859_1_backport_logic(self) -> None:
        fix = "1:9.6p1-3ubuntu13.3"
        self.assertTrue(
            is_pkg_patched("1:9.6p1-3ubuntu13.5", fix)
        )
        self.assertTrue(
            is_pkg_patched("1:9.6p1-3ubuntu13.3", fix)
        )
        self.assertFalse(
            is_pkg_patched("1:9.6p1-3ubuntu13", fix)
        )

    def test_iam_arn_bug_and_priv_esc_detected(self) -> None:
        bad = {
            "Statement": [{
                "Sid": "S1",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "iam:PassRole"],
                "Resource": "arn:aws:s3:::meridian-bkp-123",
            }]
        }
        rules = {f["rule"] for f in audit_iam_policy(bad)}
        self.assertIn("IAM_PRIV_ESC", rules)
        self.assertIn("S3_ARN_MISSING_OBJ", rules)
        self.assertIn("MISSING_TLS_DENY", rules)


if __name__ == "__main__":
    unittest.main()
