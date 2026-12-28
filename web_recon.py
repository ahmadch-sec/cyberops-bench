#!/usr/bin/env python3
"""web_recon.py — Header Grader & Soft-404 Auditor (Ch. 5)."""
from __future__ import annotations

import argparse
import hashlib
import urllib.error
import urllib.request
from pathlib import Path

REQUIRED_HEADERS = {
    "strict-transport-security": 20,
    "content-security-policy": 25,
    "x-content-type-options": 15,
    "x-frame-options": 15,
    "referrer-policy": 10,
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from hiding 301/302 responses."""

    def redirect_request(self, req, fp, code, msg, hdrs, url):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch_raw(
    url: str, timeout: float = 3.0
) -> tuple[int, dict[str, str], bytes]:
    """Fetch URL without following redirects or crashing."""
    req = urllib.request.Request(
        url, headers={"User-Agent": "MeridianAudit/1.0"}
    )
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            items = resp.headers.items()
            hdrs = {k.lower(): v for k, v in items}
            return resp.status, hdrs, resp.read()
    except urllib.error.HTTPError as err:
        items = err.headers.items()
        hdrs = {k.lower(): v for k, v in items}
        return err.code, hdrs, err.read()


def grade_headers(headers: dict[str, str]) -> dict:
    """Grade HTTP security headers and cookie attributes."""
    low = {k.lower(): v for k, v in headers.items()}
    score = 100
    issues: list[str] = []

    for hdr, penalty in REQUIRED_HEADERS.items():
        if hdr not in low:
            score -= penalty
            issues.append(f"MISSING:{hdr}")

    server = low.get("server", "")
    if "/" in server:
        score -= 5
        issues.append(f"VERSION_LEAK:server={server}")

    cookie = low.get("set-cookie", "")
    if cookie:
        clow = cookie.lower()
        for flag in ("httponly", "secure", "samesite"):
            if flag not in clow:
                score -= 5
                issues.append(f"COOKIE_MISSING:{flag}")

    score = max(0, score)
    grade = (
        "A" if score >= 90 else
        "B" if score >= 75 else
        "C" if score >= 60 else
        "D" if score >= 40 else "F"
    )
    return {"score": score, "grade": grade, "issues": issues}


def calibrate_soft404(base_url: str) -> dict:
    """Measure Soft-404 status, length, and SHA-256."""
    base = base_url.rstrip("/")
    probes = ["/__mrd_cal_9f8a1b", "/__mrd_cal_4c7e2d"]
    samples = []
    for path in probes:
        code, _, body = fetch_raw(base + path)
        samples.append({
            "status": code,
            "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        })
    active = samples[0]["status"] == 200
    return {
        "active": active,
        "status": samples[0]["status"],
        "length": samples[0]["length"],
        "sha256": samples[0]["sha256"],
    }


def is_soft404(
    status: int,
    body: bytes,
    baseline: dict,
    tol: int = 12,
) -> bool:
    """Return True if response matches Soft-404 baseline."""
    if not baseline.get("active"):
        return False
    if status != baseline["status"]:
        return False
    digest = hashlib.sha256(body).hexdigest()
    if digest == baseline["sha256"]:
        return True
    return abs(len(body) - baseline["length"]) <= tol


def enumerate_paths(
    base_url: str, words: list[str]
) -> tuple[dict, list[dict]]:
    """Probe wordlist paths while filtering Soft-404 noise."""
    base = base_url.rstrip("/")
    cal = calibrate_soft404(base)
    discovered: list[dict] = []

    for word in words:
        w = word.strip().lstrip("/")
        if not w or w.startswith("#"):
            continue
        code, hdrs, body = fetch_raw(f"{base}/{w}")
        if code == 404 or is_soft404(code, body, cal):
            continue
        loc = hdrs.get("location", "")
        raw_ct = hdrs.get("content-type", "")
        discovered.append({
            "path": f"/{w}",
            "status": code,
            "length": len(body),
            "ctype": raw_ct.split(";")[0],
            "location": loc,
        })
    return cal, discovered


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="HTTP header grader & Soft-404 auditor."
    )
    p.add_argument("--url", default="http://127.0.0.1:18080")
    p.add_argument("--wordlist", type=Path, required=True)
    args = p.parse_args(argv)

    code, hdrs, _ = fetch_raw(args.url)
    rep = grade_headers(hdrs)
    print(f"=== HEADER POSTURE ({args.url} -> {code}) ===")
    print(f"Score: {rep['score']}/100 (Grade {rep['grade']})")
    for iss in rep["issues"]:
        print(f"  [WARN] {iss}")

    raw_wl = args.wordlist.read_text(encoding="utf-8")
    cal, hits = enumerate_paths(args.url, raw_wl.splitlines())
    print(
        f"=== SOFT-404 BASELINE: active={cal['active']} "
        f"status={cal['status']} len={cal['length']} ==="
    )
    print(f"=== REAL ASSETS FOUND ({len(hits)}) ===")
    for h in hits:
        loc = h["location"]
        extra = f" -> {loc}" if loc else ""
        print(
            f"  [{h['status']}] {h['path']:18s} "
            f"({h['length']:4d}B, {h['ctype']}){extra}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
