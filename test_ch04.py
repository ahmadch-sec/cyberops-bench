#!/usr/bin/env python3
"""Unit tests for Chapter 4 banner sanitizer & TLS audit."""
import datetime as dt
import unittest
from net_probe import (
    audit_tls_metadata,
    is_private_lab_ip,
    sanitize_banner,
)


class TestNetProbe(unittest.TestCase):
    def test_sanitize_strips_ansi_and_controls(self) -> None:
        raw = b"\x1b[31mSSH-2.0-Test\r\n\x07OK\x00"
        cleaned = sanitize_banner(raw)
        self.assertEqual(cleaned, "SSH-2.0-Test OK")

    def test_public_ip_blocked(self) -> None:
        self.assertTrue(is_private_lab_ip("127.0.0.1"))
        self.assertTrue(is_private_lab_ip("10.10.20.10"))
        self.assertFalse(is_private_lab_ip("8.8.8.8"))

    def test_tls_flags_weak_and_expired(self) -> None:
        now = dt.datetime(
            2026, 12, 28, tzinfo=dt.timezone.utc
        )
        res = audit_tls_metadata(
            tls_version="TLSv1.1",
            not_after="Dec 01 00:00:00 2026 GMT",
            san_hosts=["other.meridian.internal"],
            expected_host="web01.meridian.internal",
            now_utc=now,
        )
        self.assertIn("WEAK_TLS_VERSION:TLSv1.1", res)
        self.assertIn("CERT_EXPIRED:27d", res)
        self.assertIn(
            "SAN_MISMATCH:web01.meridian.internal", res
        )


if __name__ == "__main__":
    unittest.main()
