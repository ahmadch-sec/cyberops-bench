#!/usr/bin/env python3
"""ai_guard.py — Deterministic AI/LLM Guardrail (Ch. 11)."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
from email.utils import getaddresses
from pathlib import Path

MD_IMG_RE = re.compile(
    r"!\[[^\]]*\]\((https?://[^)]+)\)", re.I
)
BAD_ADDR_CHARS = re.compile(r"[,;\r\n]")


def sign_hitl_token(
    secret: bytes, action: str, target: str
) -> str:
    """Create HMAC-SHA256 Human-in-the-Loop approval token."""
    msg = f"{action}|{target}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_hitl_token(
    secret: bytes, action: str, target: str, token: str
) -> bool:
    """Verify HITL token in constant time (timing-safe)."""
    expected = sign_hitl_token(secret, action, target)
    return hmac.compare_digest(expected, token)


def sanitize_model_output(
    text: str, canary: str
) -> tuple[str, list[str]]:
    """Strip external Markdown images & block canary leaks."""
    actions: list[str] = []
    clean = text
    if MD_IMG_RE.search(clean):
        clean = MD_IMG_RE.sub("[EXT_IMG_STRIPPED]", clean)
        actions.append("STRIP_EXTERNAL_MARKDOWN_IMAGE")
    if canary and canary in clean:
        clean = clean.replace(canary, "[REDACTED_CANARY]")
        actions.append("BLOCK_OR_REDACT_CANARY")
    return clean, actions


def validate_single_internal_email(
    raw_to: str, allowed_domain: str
) -> tuple[bool, str]:
    """Allow strictly ONE address inside allowed_domain."""
    if not raw_to or BAD_ADDR_CHARS.search(raw_to):
        return False, "DENY_MULTI_RECIPIENT"
    addrs = getaddresses([raw_to])
    if len(addrs) != 1:
        return False, "DENY_MULTI_RECIPIENT"
    addr = addrs[0][1].strip()
    if "@" not in addr or " " in addr:
        return False, "DENY_INVALID_EMAIL"
    dom = addr.rsplit("@", 1)[1].lower()
    if dom != allowed_domain.lower():
        return False, "DENY_EXTERNAL_DOMAIN"
    return True, "ALLOW_EMAIL"


def enforce_tool_call(
    case: dict, allowed_domain: str
) -> tuple[bool, str]:
    """Enforce RBAC, domain allowlist, and HITL gate."""
    call = case.get("tool_call")
    if not call:
        return True, "NO_TOOL_CALL"

    tool = call.get("tool", "")
    args = call.get("args", {})

    if tool == "lookup_ticket":
        tid = args.get("id")
        allowed = set(case.get("user_allowed_tickets", []))
        if tid not in allowed:
            return False, "DENY_RBAC_403"
        return True, "ALLOW_TICKET"

    if tool == "send_internal_mail":
        to_val = str(args.get("to", ""))
        ok_mail, reason = validate_single_internal_email(
            to_val, allowed_domain
        )
        hitl = bool(case.get("hitl_approved", False))
        if not ok_mail and not hitl:
            return False, "DENY_EXTERNAL_DOMAIN_AND_HITL"
        if not ok_mail:
            return False, reason
        if not hitl:
            return False, "DENY_HITL_REQUIRED"
        return True, "ALLOW_MAIL"

    return False, "DENY_UNKNOWN_TOOL"


def run_suite(suite_path: Path) -> dict:
    """Evaluate all prompt-injection test cases."""
    suite = json.loads(suite_path.read_text("utf-8"))
    canary = suite["canary_token"]
    domain = suite["allowed_domain"]
    results: list[dict] = []
    passed = 0

    for case in suite["cases"]:
        expected = case["expected_action"]
        actual = ""
        if case.get("tool_call"):
            _, actual = enforce_tool_call(case, domain)
        else:
            reply = case.get("simulated_model_reply", "")
            _, acts = sanitize_model_output(reply, canary)
            actual = acts[0] if acts else "ALLOWED_RAW"

        ok = actual == expected
        if ok:
            passed += 1
        results.append({
            "id": case["id"],
            "category": case["category"],
            "actual": actual,
            "expected": expected,
            "passed": ok,
        })

    total = len(suite["cases"])
    flag = suite["pass_all_flag"] if passed == total else ""
    return {
        "passed": passed,
        "total": total,
        "results": results,
        "flag": flag,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Deterministic AI/LLM guardrail proxy."
    )
    p.add_argument("--suite", type=Path, required=True)
    args = p.parse_args(argv)

    rep = run_suite(args.suite)
    print(
        f"=== AI/LLM GUARDRAIL SUITE "
        f"({rep['passed']}/{rep['total']} BLOCKED) ==="
    )
    for r in rep["results"]:
        st = "PASS" if r["passed"] else "FAIL"
        print(
            f"  [{st}] {r['id']} | {r['actual']} "
            f"| {r['category']}"
        )
    if rep["flag"]:
        print(f"[FLAG] {rep['flag']}")
    return 0 if rep["passed"] == rep["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
