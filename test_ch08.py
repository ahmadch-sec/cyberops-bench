#!/usr/bin/env python3
"""Unit tests for Ch. 8 Sigma rule matcher & UTC timeline."""
import unittest
from timeline_builder import match_sigma_rule


class TestSigmaEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.rule = {
            "id": "R-01",
            "event_id": 1,
            "parent_endswith": ["WINWORD.EXE"],
            "image_endswith": ["powershell.exe"],
            "cmdline_contains_any": ["-ec ", "-enc "],
        }

    def test_matches_encoded_office_spawn(self) -> None:
        ev = {
            "EventId": 1,
            "ParentImage": "C:\\Office\\WINWORD.EXE",
            "Image": "C:\\Windows\\powershell.exe",
            "CommandLine": "powershell.exe -ec AAAA",
        }
        self.assertTrue(match_sigma_rule(ev, self.rule))

    def test_benign_explorer_spawn_ignored(self) -> None:
        ev = {
            "EventId": 1,
            "ParentImage": "C:\\Windows\\explorer.exe",
            "Image": "C:\\Windows\\powershell.exe",
            "CommandLine": "powershell.exe -ec AAAA",
        }
        self.assertFalse(match_sigma_rule(ev, self.rule))


if __name__ == "__main__":
    unittest.main()
