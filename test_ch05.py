#!/usr/bin/env python3
"""Unit tests for Ch. 5 header grader & Soft-404 filter."""
import hashlib
import unittest
from web_recon import grade_headers, is_soft404


class TestWebRecon(unittest.TestCase):
    def test_hardened_headers_score_a(self) -> None:
        hdrs = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Set-Cookie": (
                "sid=1; HttpOnly; Secure; SameSite=Lax"
            ),
        }
        res = grade_headers(hdrs)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")

    def test_soft404_exact_and_tolerance(self) -> None:
        body = b"Notice: page not found ref=12345"
        cal = {
            "active": True,
            "status": 200,
            "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        self.assertTrue(is_soft404(200, body, cal))
        real = b'{"env":"prod"}' * 8
        self.assertFalse(is_soft404(200, real, cal))


if __name__ == "__main__":
    unittest.main()
