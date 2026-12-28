#!/usr/bin/env python3
"""Unit tests for Ch. 10 PNG repair & Zip-Slip guard."""
import unittest
from pathlib import Path
from byte_carver import (
    is_safe_zip_member,
    repair_png_signature,
)


class TestByteCarver(unittest.TestCase):
    def test_zip_slip_blocks_traversal_and_abs(self) -> None:
        base = Path("/tmp/extract_sandbox")
        ok = is_safe_zip_member(base, "notes/a.txt")
        self.assertTrue(ok)
        self.assertFalse(
            is_safe_zip_member(base, "../../etc/cron.d/bad")
        )
        abs_bad = is_safe_zip_member(base, "/etc/passwd")
        self.assertFalse(abs_bad)

    def test_png_zeroed_header_repaired(self) -> None:
        corrupt = b"\x00\x00\x00\x00\r\n\x1a\nPAYLOAD"
        fixed, flag = repair_png_signature(corrupt)
        self.assertTrue(flag)
        self.assertEqual(fixed[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
