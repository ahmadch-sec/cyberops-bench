#!/usr/bin/env python3
"""Unit tests for Chapter 6 AST SAST & JWT auditor."""
import ast
import unittest
from appsec_lint import (
    SecurityASTVisitor,
    audit_jwt,
    classify_hash,
)


class TestAppSecLint(unittest.TestCase):
    def _scan_src(self, code: str) -> list[str]:
        tree = ast.parse(code)
        vis = SecurityASTVisitor("mem.py")
        vis.visit(tree)
        return [f["rule"] for f in vis.findings]

    def test_catches_real_bugs_without_false_positives(self):
        bad = (
            "import subprocess, hashlib\n"
            "def f(c, u):\n"
            "  q = f'SELECT * FROM t WHERE u={u}'\n"
            "  c.execute(q)\n"
            "  subprocess.run('id', shell=True)\n"
            "  hashlib.md5(b'pw')\n"
        )
        rules = self._scan_src(bad)
        self.assertEqual(
            rules,
            ["SQLI_FSTRING", "SUBPROCESS_SHELL_TRUE",
             "WEAK_HASH_MD5"],
        )
        good = (
            "import subprocess, hashlib\n"
            "def g(c, u):\n"
            "  c.execute('SELECT 1 WHERE u=%s', (u,))\n"
            "  subprocess.run(['id'], shell=False)\n"
            "  hashlib.md5(b'etag', usedforsecurity=False)\n"
        )
        self.assertEqual(self._scan_src(good), [])

    def test_hash_and_jwt_checks(self) -> None:
        self.assertTrue(
            classify_hash("e10adc3949ba59abbe56e057f20f883e")
            .startswith("WEAK")
        )
        res = audit_jwt("not.a.valid.jwt")
        self.assertIn("INVALID_JWT_FORMAT", res["issues"])


if __name__ == "__main__":
    unittest.main()
