#!/usr/bin/env python3
"""appsec_lint.py — AST SAST, JWT & Hash Audit (Ch. 6)."""
from __future__ import annotations

import argparse
import ast
import base64
import json
import re
from pathlib import Path

SQL_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.I
)


class SecurityASTVisitor(ast.NodeVisitor):
    """Walk Python AST for SQLi, shell=True, & weak hash."""

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.findings: list[dict] = []
        self._sql_fstring_vars: set[str] = set()

    def _add(
        self, node: ast.AST, rule: str, msg: str
    ) -> None:
        self.findings.append({
            "file": self.filename,
            "line": getattr(node, "lineno", 0),
            "rule": rule,
            "message": msg,
        })

    def _has_sql_keyword(self, joined: ast.JoinedStr) -> bool:
        parts = [
            v.value for v in joined.values
            if isinstance(v, ast.Constant)
            and isinstance(v.value, str)
        ]
        return bool(SQL_RE.search("".join(parts)))

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.JoinedStr):
            if self._has_sql_keyword(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self._sql_fstring_vars.add(tgt.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        # 1. Dangerous eval() / exec() calls
        if isinstance(func, ast.Name):
            if func.id in ("eval", "exec"):
                self._add(
                    node, "DANGEROUS_EVAL",
                    f"Avoid dynamic {func.id}() call",
                )

        if isinstance(func, ast.Attribute):
            attr = func.attr
            # 2. cursor.execute(f"SELECT...") or tainted var
            if attr == "execute" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.JoinedStr):
                    self._add(
                        node, "SQLI_FSTRING",
                        "Direct f-string passed to execute()",
                    )
                elif (
                    isinstance(arg0, ast.Name)
                    and arg0.id in self._sql_fstring_vars
                ):
                    self._add(
                        node, "SQLI_FSTRING",
                        f"Tainted SQL f-string '{arg0.id}' "
                        f"passed to execute()",
                    )

            # 3. subprocess.run/Popen/call(..., shell=True)
            sub_ops = ("run", "Popen", "call", "check_output")
            if attr in sub_ops:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        self._add(
                            node, "SUBPROCESS_SHELL_TRUE",
                            f"subprocess.{attr}() shell=True",
                        )

            # 4. Weak hashlib.md5() / hashlib.sha1()
            if attr in ("md5", "sha1"):
                not_sec = any(
                    kw.arg == "usedforsecurity"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                )
                if not not_sec:
                    self._add(
                        node, f"WEAK_HASH_{attr.upper()}",
                        f"hashlib.{attr}() weak for security",
                    )

        self.generic_visit(node)


def scan_python_dir(repo_dir: Path) -> list[dict]:
    """Parse every .py file in repo_dir via ast.parse()."""
    all_hits: list[dict] = []
    for py_file in sorted(repo_dir.rglob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=py_file.name)
        vis = SecurityASTVisitor(py_file.name)
        vis.visit(tree)
        all_hits.extend(vis.findings)
    return all_hits


def _b64url_json(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def audit_jwt(token: str) -> dict:
    """Decode JWT header/payload offline and flag flaws."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"issues": ["INVALID_JWT_FORMAT"]}
    hdr = _b64url_json(parts[0])
    pay = _b64url_json(parts[1])
    issues: list[str] = []
    alg = str(hdr.get("alg", "")).lower()
    if not alg or alg == "none":
        issues.append("CRITICAL:alg_none")
    if not parts[2]:
        issues.append("CRITICAL:empty_signature")
    if "exp" not in pay:
        issues.append("WARN:missing_exp")
    return {"header": hdr, "payload": pay, "issues": issues}


def classify_hash(digest: str) -> str:
    """Classify common password hash formats by posture."""
    s = digest.strip()
    if s.startswith("$argon2id$"):
        return "STRONG  | Argon2id"
    if re.match(r"^\$2[aby]\$\d{2}\$.{53}$", s):
        return "GOOD    | bcrypt"
    if re.match(r"^[a-fA-F0-9]{32}$", s):
        return "WEAK    | MD5 (fast hash)"
    if re.match(r"^[a-fA-F0-9]{40}$", s):
        return "WEAK    | SHA-1 (fast hash)"
    return "UNKNOWN | Unrecognized format"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="AST SAST scanner, JWT & hash auditor."
    )
    p.add_argument("--repo", type=Path)
    p.add_argument("--jwts", type=Path)
    p.add_argument("--hashes", type=Path)
    args = p.parse_args(argv)

    if args.repo:
        hits = scan_python_dir(args.repo)
        print(f"=== AST SAST FINDINGS ({len(hits)}) ===")
        for h in hits:
            print(
                f"  [{h['rule']}] {h['file']}:{h['line']} "
                f"-> {h['message']}"
            )

    if args.jwts:
        raw_j = args.jwts.read_text(encoding="utf-8")
        data = json.loads(raw_j)
        print("=== JWT POSTURE AUDIT ===")
        for label, tok in data.items():
            res = audit_jwt(tok)
            tags = ", ".join(res["issues"]) or "OK"
            print(f"  {label}: {tags}")
            flag = res.get("payload", {}).get("audit_flag")
            if flag:
                print(f"    -> Extracted: {flag}")

    if args.hashes:
        print("=== PASSWORD HASH POSTURE ===")
        for ln in args.hashes.read_text("utf-8").splitlines():
            if ln.strip():
                print(f"  {classify_hash(ln)} ({ln[:14]}...)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
