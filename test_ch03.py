#!/usr/bin/env python3
"""Unit tests for Chapter 3 safe_run & JSONL streaming."""
import unittest
from triage_runner import safe_run


class TestSafeSubprocess(unittest.TestCase):
    def test_allowlisted_command_succeeds(self) -> None:
        res = safe_run(["uname", "-s"])
        self.assertEqual(res.returncode, 0)
        self.assertTrue(len(res.stdout.strip()) > 0)

    def test_unlisted_binary_blocked(self) -> None:
        with self.assertRaises(PermissionError):
            safe_run(["sh", "-c", "id"])

    def test_metacharacter_injection_blocked(self) -> None:
        with self.assertRaises(ValueError):
            safe_run(["uname", "-s;id"])


if __name__ == "__main__":
    unittest.main()
