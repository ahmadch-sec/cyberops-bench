#!/usr/bin/env python3
"""secret_audit.py — Entropy & Permission Auditor (Ch. 2)."""
from __future__ import annotations

import argparse
import json
import math
import re
import stat
from collections import Counter
from pathlib import Path

KV_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]"
    r"\s*[\"']?([^\s\"']+)"
)
SECRET_NAME_RE = re.compile(
    r"(key|secret|token|pass|pwd|cred|auth|env)",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy H(X) in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (c / length) * math.log2(c / length)
        for c in counts.values()
    )


def is_benign_value(val: str) -> bool:
    """Filter obvious URLs, paths, and CTF flag strings."""
    low = val.lower()
    if low.startswith(("http://", "https://", "/", "./")):
        return True
    if low.startswith("flag{") and low.endswith("}"):
        return True
    return False


def scan_secrets(
    root: Path,
    min_entropy: float = 4.2,
    min_len: int = 16,
) -> list[dict]:
    """Walk directory (with dotfiles) for secret tokens."""
    hits: list[dict] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, PermissionError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            m = KV_RE.match(line)
            if not m:
                continue
            key, val = m.group(1), m.group(2)
            if len(val) < min_len or is_benign_value(val):
                continue
            ent = shannon_entropy(val)
            if ent >= min_entropy:
                hits.append({
                    "file": path.relative_to(root).as_posix(),
                    "line": lineno,
                    "key": key,
                    "length": len(val),
                    "entropy": round(ent, 4),
                    "preview": f"{val[:4]}...{val[-4:]}",
                })
    return hits


def classify_mode(
    path_str: str, mode_int: int, is_dir: bool = False
) -> list[str]:
    """Flag SUID/SGID, world-writable, or exposed secrets."""
    issues: list[str] = []
    if mode_int & stat.S_ISUID:
        issues.append("SUID_ROOT_REVIEW")
    if mode_int & stat.S_ISGID:
        issues.append("SGID_BIT_SET")
    if mode_int & stat.S_IWOTH:
        issues.append("WORLD_WRITABLE")
    if is_dir and (mode_int & stat.S_IWGRP):
        issues.append("GROUP_WRITABLE_DIR")
    if not is_dir and (mode_int & stat.S_IROTH):
        if SECRET_NAME_RE.search(path_str):
            issues.append("WORLD_READABLE_SECRET")
    return issues


def audit_manifest(manifest_path: Path) -> list[dict]:
    """Audit cross-platform POSIX permission snapshot JSON."""
    entries = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )
    findings: list[dict] = []
    for item in entries:
        mode_int = int(item["mode"], 8)
        is_dir = item.get("type") == "dir"
        flags = classify_mode(item["path"], mode_int, is_dir)
        if flags:
            findings.append({
                "path": item["path"],
                "mode": item["mode"],
                "owner": f"{item['owner']}:{item['group']}",
                "issues": flags,
            })
    return findings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Audit secrets (entropy) & permissions."
    )
    p.add_argument("--scan-dir", type=Path)
    p.add_argument("--manifest", type=Path)
    p.add_argument("--min-entropy", type=float, default=4.2)
    args = p.parse_args(argv)

    if args.scan_dir:
        hits = scan_secrets(args.scan_dir, args.min_entropy)
        print(f"=== HIGH-ENTROPY SECRETS ({len(hits)}) ===")
        for h in hits:
            print(
                f"[HIGH] {h['file']}:{h['line']} | "
                f"{h['key']} | H={h['entropy']:.4f} "
                f"({h['preview']})"
            )

    if args.manifest:
        perms = audit_manifest(args.manifest)
        print(f"=== PERMISSION FINDINGS ({len(perms)}) ===")
        for f in perms:
            tag = ", ".join(f["issues"])
            print(
                f"[PERM] {f['mode']} {f['owner']} "
                f"{f['path']} -> {tag}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
