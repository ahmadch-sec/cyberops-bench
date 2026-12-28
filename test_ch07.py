#!/usr/bin/env python3
"""Unit tests for Ch. 7 sliding-window SSH detector."""
import unittest
from auth_hunter import detect_ssh_bursts


class TestAuthHunter(unittest.TestCase):
    def test_slow_failures_do_not_trigger_burst(self) -> None:
        lines = [
            f"Dec 27 09:{m:02d}:00 web01 sshd[1]: "
            f"Failed password for admin from 10.10.20.99 "
            f"port 50000 ssh2"
            for m in range(1, 15, 2)
        ]
        res = detect_ssh_bursts(
            lines, window_sec=60, threshold=5
        )
        self.assertEqual(res["flagged_ips"], [])

    def test_burst_plus_accept_flags_compromise(self) -> None:
        lines = [
            f"Dec 27 09:14:{s:02d} web01 sshd[{s}]: "
            f"Failed password for invalid user root "
            f"from 10.10.20.99 port 51000 ssh2"
            for s in range(10, 16)
        ]
        lines.append(
            "Dec 27 09:14:20 web01 sshd[99]: "
            "Accepted password for svc-backup "
            "from 10.10.20.99 port 51099 ssh2"
        )
        res = detect_ssh_bursts(
            lines, window_sec=60, threshold=5
        )
        self.assertEqual(len(res["compromises"]), 1)
        self.assertEqual(
            res["compromises"][0]["user"], "svc-backup"
        )


if __name__ == "__main__":
    unittest.main()
