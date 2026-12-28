#!/usr/bin/env python3
"""auth_hunter.py — Sliding-Window SSH Detector (Ch. 7)."""
from __future__ import annotations

import argparse
import datetime as dt
import re
from collections import defaultdict, deque
from pathlib import Path

SSH_FAIL_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd\[\d+\]:\s+Failed password for "
    r"(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
SSH_OK_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd\[\d+\]:\s+Accepted\s+(?P<method>\S+)\s+"
    r"for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_syslog_utc(
    mon: str, day: str, hms: str, year: int = 2026
) -> dt.datetime:
    """Convert syslog 'Dec 27 09:14:02' into UTC datetime."""
    raw = f"{year} {mon} {int(day):02d} {hms}"
    return dt.datetime.strptime(
        raw, "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=dt.timezone.utc)


def detect_ssh_bursts(
    lines: list[str],
    window_sec: int = 90,
    threshold: int = 10,
    year: int = 2026,
) -> dict:
    """Detect sliding-window bursts and post-burst logins."""
    win: dict[str, deque[dt.datetime]] = defaultdict(deque)
    total_fails: dict[str, int] = defaultdict(int)
    peak_win: dict[str, int] = defaultdict(int)
    flagged_ips: set[str] = set()
    compromises: list[dict] = []
    span = dt.timedelta(seconds=window_sec)

    for line in lines:
        mf = SSH_FAIL_RE.match(line)
        if mf:
            ts = parse_syslog_utc(
                mf["mon"], mf["day"], mf["hms"], year
            )
            ip = mf["ip"]
            total_fails[ip] += 1
            q = win[ip]
            q.append(ts)
            while q and (ts - q[0]) > span:
                q.popleft()
            if len(q) > peak_win[ip]:
                peak_win[ip] = len(q)
            if len(q) >= threshold:
                flagged_ips.add(ip)
            continue

        mo = SSH_OK_RE.match(line)
        if mo:
            ip = mo["ip"]
            ts = parse_syslog_utc(
                mo["mon"], mo["day"], mo["hms"], year
            )
            q = win[ip]
            while q and (ts - q[0]) > span:
                q.popleft()
            if ip in flagged_ips and len(q) >= threshold:
                compromises.append({
                    "ip": ip,
                    "user": mo["user"],
                    "method": mo["method"],
                    "time_utc": ts.strftime("%H:%M:%S"),
                    "total_fails": total_fails[ip],
                    "window_fails": len(q),
                })

    return {
        "total_fails": dict(total_fails),
        "peak_window": dict(peak_win),
        "flagged_ips": sorted(flagged_ips),
        "compromises": compromises,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Sliding-window SSH brute-force hunter."
    )
    p.add_argument("--log", type=Path, required=True)
    p.add_argument("--window", type=int, default=90)
    p.add_argument("--threshold", type=int, default=10)
    args = p.parse_args(argv)

    lines = args.log.read_text("utf-8").splitlines()
    res = detect_ssh_bursts(
        lines, args.window, args.threshold
    )
    print(
        f"=== SSH SLIDING-WINDOW AUDIT "
        f"(W={args.window}s, T={args.threshold}) ==="
    )
    flagged = set(res["flagged_ips"])
    for ip, cnt in sorted(
        res["total_fails"].items(),
        key=lambda kv: kv[1],
        reverse=True,
    ):
        pk = res["peak_window"].get(ip, 0)
        tag = "BURST" if ip in flagged else "NORMAL"
        print(
            f"  [{tag:6s}] {ip:15s} | "
            f"total={cnt:3d} | peak_win={pk:3d}"
        )

    for c in res["compromises"]:
        print(
            f"  [COMPROMISE] {c['ip']} -> user={c['user']} "
            f"({c['method']}) at {c['time_utc']} UTC "
            f"after {c['total_fails']} fails!"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
