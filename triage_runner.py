#!/usr/bin/env python3
"""triage_runner.py — JSONL Stream & Safe Exec (Ch. 3)."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Iterator

SAFE_BINS = frozenset({"python3", "uname", "whoami", "id"})
SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")


def stream_jsonl(path: Path) -> Iterator[tuple[int, dict]]:
    """Yield (line_no, record) lazily in O(1) RAM."""
    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                yield lineno, json.loads(line)
            except json.JSONDecodeError:
                continue


def analyze_telemetry(
    path: Path,
    target_level: str = "CRITICAL",
) -> dict:
    """Summarize 50k+ JSONL records in constant memory."""
    levels: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    anomalies: list[dict] = []
    total = 0

    for lineno, rec in stream_jsonl(path):
        total += 1
        lvl = str(rec.get("level", "UNKNOWN"))
        levels[lvl] += 1
        hosts[str(rec.get("host", "unknown"))] += 1
        if lvl == target_level:
            anomalies.append({
                "line": lineno,
                "seq": rec.get("seq"),
                "ts": rec.get("ts"),
                "host": rec.get("host"),
                "src_ip": rec.get("src_ip"),
                "action": rec.get("action"),
                "detail": rec.get("detail"),
            })

    return {
        "total_events": total,
        "levels": dict(levels),
        "top_hosts": hosts.most_common(4),
        "anomalies": anomalies,
    }


def safe_run(
    argv: list[str],
    timeout_sec: float = 5.0,
) -> subprocess.CompletedProcess[str]:
    """Execute allowlisted command with shell=False."""
    if not argv:
        raise ValueError("Command list cannot be empty")
    binary = Path(argv[0]).name
    if binary not in SAFE_BINS:
        raise PermissionError(f"Binary blocked: {binary}")
    for arg in argv[1:]:
        if not SAFE_ARG_RE.match(arg):
            raise ValueError(f"Unsafe arg rejected: {arg!r}")
    return subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Stream JSONL logs & run safe ops."
    )
    p.add_argument("--jsonl", type=Path, required=True)
    p.add_argument("--level", default="CRITICAL")
    p.add_argument("--bench-mem", action="store_true")
    args = p.parse_args(argv)

    if args.bench_mem:
        tracemalloc.start()
    summary = analyze_telemetry(args.jsonl, args.level)
    peak_kb = 0.0
    if args.bench_mem:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_kb = peak / 1024.0

    print(f"Events streamed : {summary['total_events']:,}")
    print(f"Level counts    : {summary['levels']}")
    if args.bench_mem:
        print(f"Peak Python RAM : {peak_kb:.1f} KiB")
    for hit in summary["anomalies"]:
        print(
            f"[ALERT] Line {hit['line']} | {hit['ts']} | "
            f"{hit['host']} <- {hit['src_ip']}"
        )
        print(f"        {hit['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
