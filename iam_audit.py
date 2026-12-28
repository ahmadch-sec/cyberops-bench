#!/usr/bin/env python3
"""iam_audit.py — AWS IAM, CloudTrail & CVE Audit (Ch. 12)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ESCALATION_ACTIONS = frozenset({
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
    "iam:createaccesskey",
    "iam:passrole",
    "iam:attachrolepolicy",
    "iam:*",
    "*",
})
BUCKET_ARN_RE = re.compile(r"^arn:aws:s3:::[^/]+$")
OBJECT_ARN_RE = re.compile(r"^arn:aws:s3:::[^/]+/.+$")


def parse_deb_version(ver: str) -> tuple[int, tuple]:
    """Parse '1:9.6p1-3ubuntu13.5' into comparable key."""
    epoch = 0
    rest = ver.strip()
    if ":" in rest:
        ep_s, rest = rest.split(":", 1)
        epoch = int(ep_s)
    tokens = re.findall(r"\d+|[A-Za-z]+", rest)
    key = tuple(
        (0, int(t)) if t.isdigit() else (1, t.lower())
        for t in tokens
    )
    return epoch, key


def is_pkg_patched(installed: str, fixed_in: str) -> bool:
    """Return True if installed version >= fixed_in."""
    return parse_deb_version(installed) >= parse_deb_version(
        fixed_in
    )


def audit_cve_inventory(inv_path: Path) -> dict:
    """Check Ubuntu/Debian backports to eliminate FPs."""
    doc = json.loads(inv_path.read_text("utf-8"))
    results: list[dict] = []
    for h in doc["hosts"]:
        ok = is_pkg_patched(h["installed"], h["fixed_in"])
        results.append({
            "host": h["host"],
            "banner": h["banner"],
            "installed": h["installed"],
            "status": "PATCHED" if ok else "VULNERABLE",
        })
    return {
        "cve": doc["cve"],
        "advisory": doc["advisory"],
        "hosts": results,
        "flag": doc.get("flag", ""),
    }


def _as_list(val) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]


def audit_iam_policy(policy: dict) -> list[dict]:
    """Audit IAM policy for wildcards, esc, ARNs, and TLS."""
    stmts = policy.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    findings: list[dict] = []
    has_tls_deny = False

    for st in stmts:
        sid = st.get("Sid", "(no-sid)")
        eff = str(st.get("Effect", ""))
        acts = _as_list(st.get("Action"))
        res = _as_list(st.get("Resource"))
        cond = st.get("Condition", {})

        bool_cond = cond.get("Bool", {})
        if (
            eff == "Deny"
            and str(bool_cond.get("aws:SecureTransport"))
            .lower()
            == "false"
        ):
            has_tls_deny = True

        if eff != "Allow":
            continue

        for act in acts:
            al = act.lower()
            if al == "*" or al.endswith(":*"):
                findings.append({
                    "sev": "CRITICAL",
                    "sid": sid,
                    "rule": "WILDCARD_ACTION",
                    "detail": f"Action '{act}' breaks LP",
                })
            if al in ESCALATION_ACTIONS:
                findings.append({
                    "sev": "CRITICAL",
                    "sid": sid,
                    "rule": "IAM_PRIV_ESC",
                    "detail": f"Escalation action '{act}'",
                })
            for r in res:
                if r == "*":
                    findings.append({
                        "sev": "HIGH",
                        "sid": sid,
                        "rule": "WILDCARD_RESOURCE",
                        "detail": f"Res '*' with '{act}'",
                    })
                if al in ("s3:getobject", "s3:putobject"):
                    if BUCKET_ARN_RE.match(r):
                        findings.append({
                            "sev": "WARN",
                            "sid": sid,
                            "rule": "S3_ARN_MISSING_OBJ",
                            "detail": f"{act} on bare bucket",
                        })
                if al == "s3:listbucket":
                    if OBJECT_ARN_RE.match(r):
                        findings.append({
                            "sev": "WARN",
                            "sid": sid,
                            "rule": "S3_ARN_BUCKET_OP",
                            "detail": "ListBucket on obj ARN",
                        })

    if not has_tls_deny:
        findings.append({
            "sev": "MEDIUM",
            "sid": "GLOBAL",
            "rule": "MISSING_TLS_DENY",
            "detail": "No aws:SecureTransport Deny rule",
        })
    return findings


def audit_cloudtrail(ct_path: Path) -> list[dict]:
    """Correlate CloudTrail recon and S3 data exfiltration."""
    hits: list[dict] = []
    for raw in ct_path.read_text("utf-8").splitlines():
        if not raw.strip():
            continue
        ev = json.loads(raw)
        if ev.get("eventName") in (
            "GetCallerIdentity",
            "ListBuckets",
            "GetObject",
        ):
            hits.append(ev)
    return hits


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="AWS IAM, CloudTrail & CVE checker."
    )
    p.add_argument("--policy", type=Path)
    p.add_argument("--cve", type=Path)
    p.add_argument("--cloudtrail", type=Path)
    args = p.parse_args(argv)

    if args.policy:
        pol = json.loads(args.policy.read_text("utf-8"))
        hits = audit_iam_policy(pol)
        pname = args.policy.name
        print(f"=== IAM AUDIT ({pname}: {len(hits)}) ===")
        if not hits:
            print("  [PASS] Least-privilege & TLS verified.")
        for h in hits:
            print(
                f"  [{h['sev']:8s}] {h['sid']} | "
                f"{h['rule']} -> {h['detail']}"
            )

    if args.cve:
        rep = audit_cve_inventory(args.cve)
        print(f"=== {rep['cve']} ({rep['advisory']}) ===")
        for h in rep["hosts"]:
            print(
                f"  [{h['status']:10s}] {h['host']:7s} | "
                f"{h['installed']}"
            )
        if rep["flag"]:
            print(f"[FLAG] {rep['flag']}")

    if args.cloudtrail:
        evs = audit_cloudtrail(args.cloudtrail)
        print(f"=== CLOUDTRAIL CHAIN ({len(evs)} events) ===")
        for e in evs:
            key = f" ({e['key']})" if "key" in e else ""
            src = e["sourceIPAddress"]
            ename = e["eventName"]
            print(
                f"  {e['eventTime']} | {e['userName']} <- "
                f"{src} | {ename}{key}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
