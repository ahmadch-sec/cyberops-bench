#!/usr/bin/env python3
"""phish_triage.py — .eml Forensics & Decoder (Ch. 9)."""
from __future__ import annotations

import argparse
import base64
import email
import re
from email import policy
from email.utils import parseaddr
from pathlib import Path

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
STAGE2_RE = re.compile(
    r"X-Debug-Stage2-XOR5A-B64:\s*([A-Za-z0-9+/=]+)"
)


def defang(indicator: str) -> str:
    """Safely defang URLs, IPs, and emails for SOC tickets."""
    out = re.sub(r"^http", "hxxp", indicator, flags=re.I)
    return out.replace(".", "[.]").replace("@", "[@]")


def decode_powershell_ec(b64_text: str) -> str:
    """Decode Windows PowerShell -ec (Base64 UTF-16LE)."""
    clean = "".join(b64_text.split())
    raw = base64.b64decode(clean)
    return raw.decode("utf-16le")


def decode_b64_xor(b64_text: str, key: int = 0x5A) -> str:
    """Decode Base64 payload masked with single-byte XOR."""
    raw = base64.b64decode("".join(b64_text.split()))
    plain = bytes(b ^ key for b in raw)
    return plain.decode("utf-8", errors="replace")


def domain_of(header_val: str) -> str:
    """Extract lowercase domain from an RFC 5322 header."""
    _, addr = parseaddr(header_val or "")
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].lower()


def analyze_eml(eml_path: Path) -> dict:
    """Parse .eml headers, auth results, hops, and IOCs."""
    msg = email.message_from_bytes(
        eml_path.read_bytes(), policy=policy.default
    )
    from_dom = domain_of(msg.get("From", ""))
    rp_dom = domain_of(msg.get("Return-Path", ""))
    rt_dom = domain_of(msg.get("Reply-To", ""))

    auth_res = str(msg.get("Authentication-Results", ""))
    received = [str(h) for h in msg.get_all("Received", [])]
    origin_hop = received[-1] if received else ""
    origin_ips = IPV4_RE.findall(origin_hop)
    orig_ip = defang(origin_ips[0]) if origin_ips else ""

    flags: list[str] = []
    if rp_dom and rp_dom != from_dom:
        flags.append(f"RETURN_PATH_MISMATCH:{rp_dom}")
    if rt_dom and rt_dom != from_dom:
        flags.append(f"REPLY_TO_MISMATCH:{rt_dom}")
    if "spf=fail" in auth_res.lower():
        flags.append("SPF_FAIL")
    if "dmarc=fail" in auth_res.lower():
        flags.append("DMARC_FAIL")

    body_part = msg.get_body(preferencelist=("plain", "html"))
    body = body_part.get_content() if body_part else ""
    urls = [defang(u) for u in URL_RE.findall(body)]

    stage2 = ""
    m2 = STAGE2_RE.search(body)
    if m2:
        stage2 = decode_b64_xor(m2.group(1), key=0x5A)

    return {
        "subject": str(msg.get("Subject", "")),
        "from_domain": from_dom,
        "origin_ip": orig_ip,
        "flags": flags,
        "defanged_urls": urls,
        "stage2_decoded": stage2,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Phishing .eml triage & payload decoder."
    )
    p.add_argument("--eml", type=Path, required=True)
    p.add_argument("--ps-b64", type=Path)
    args = p.parse_args(argv)

    rep = analyze_eml(args.eml)
    print("=== PHISHING .EML TRIAGE ===")
    print(f"Subject     : {rep['subject']}")
    print(f"From Domain : {rep['from_domain']}")
    print(f"Origin IP   : {rep['origin_ip']}")
    print(f"Risk Flags  : {', '.join(rep['flags'])}")
    print(f"URLs (safe) : {', '.join(rep['defanged_urls'])}")
    if rep["stage2_decoded"]:
        print(f"Stage2 XOR  : {rep['stage2_decoded']}")

    if args.ps_b64:
        b64_raw = args.ps_b64.read_text("utf-8")
        cmd = decode_powershell_ec(b64_raw)
        print("=== POWERSHELL -EC DECODED ===")
        print(f"  {cmd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
