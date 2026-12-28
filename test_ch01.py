#!/usr/bin/env python3
"""Unit tests for Chapter 1 scope guard (mrd_cli.py)."""
import unittest
from mrd_cli import build_networks, is_in_scope


class TestScopeGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.nets = build_networks(
            ["10.10.20.0/24", "127.0.0.1/32"]
        )

    def test_authorized_ips_allowed(self) -> None:
        self.assertTrue(is_in_scope("10.10.20.10", self.nets))
        self.assertTrue(is_in_scope("127.0.0.1", self.nets))

    def test_adjacent_subnet_blocked(self) -> None:
        for ip in ("10.10.21.10", "192.168.1.42"):
            self.assertFalse(is_in_scope(ip, self.nets))

    def test_malformed_input_denied(self) -> None:
        for bad in ("10.10.20.999", "web01;id"):
            self.assertFalse(is_in_scope(bad, self.nets))


if __name__ == "__main__":
    unittest.main()
