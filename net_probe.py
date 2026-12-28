#!/usr/bin/env python3
"""net_probe.py — Async Banner & TLS Auditor (Ch. 4)."""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import ipaddress
import re
import socket
import ssl
from typing import Iterable

CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SAFE_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def is_private_lab_ip(host: str) -> bool:
    """Allow only loopback or RFC 1918 lab addresses."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in SAFE_NETS)


def sanitize_banner(raw: bytes, limit: int = 120) -> str:
    """Strip ANSI escapes and control bytes from banners."""
    text = raw.decode("utf-8", errors="replace")
    text = ANSI_RE.sub("", text)
    text = CTRL_RE.sub(" ", text)
    return " ".join(text.split())[:limit]


async def probe_port(
    host: str,
    port: int,
    sem: asyncio.Semaphore,
    timeout: float = 0.8,
) -> dict | None:
    """Connect asynchronously and grab server/HTTP banner."""
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError):
            return None

        banner = ""
        proto = "tcp"
        try:
            # 1. Server-speaks-first (SSH, SMTP, custom diag)
            try:
                data = await asyncio.wait_for(
                    reader.read(512), timeout=0.35
                )
                banner = sanitize_banner(data)
            except asyncio.TimeoutError:
                # 2. Client-speaks-first fallback (HTTP HEAD)
                req = (
                    f"HEAD / HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await writer.drain()
                data = await asyncio.wait_for(
                    reader.read(512), timeout=0.45
                )
                banner = sanitize_banner(data)
                if banner.startswith("HTTP/"):
                    proto = "http"
        except (OSError, asyncio.TimeoutError):
            banner = "(open, no banner)"
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

        return {
            "port": port,
            "proto": proto,
            "banner": banner or "(open, empty)",
        }


async def scan_ports(
    host: str,
    ports: Iterable[int],
    concurrency: int = 50,
    timeout: float = 0.8,
) -> list[dict]:
    """Scan a bounded port list with semaphore throttling."""
    if not is_private_lab_ip(host):
        raise PermissionError(f"Non-lab host blocked: {host}")
    sem = asyncio.Semaphore(concurrency)
    tasks = [
        probe_port(host, p, sem, timeout) for p in ports
    ]
    results = await asyncio.gather(*tasks)
    found = [r for r in results if r is not None]
    return sorted(found, key=lambda x: x["port"])


def audit_tls_metadata(
    tls_version: str,
    not_after: str,
    san_hosts: list[str],
    expected_host: str,
    now_utc: dt.datetime | None = None,
) -> list[str]:
    """Evaluate TLS protocol, cert expiry, and SAN match."""
    findings: list[str] = []
    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(f"WEAK_TLS_VERSION:{tls_version}")

    now = now_utc or dt.datetime.now(dt.timezone.utc)
    exp = dt.datetime.strptime(
        not_after, "%b %d %H:%M:%S %Y %Z"
    ).replace(tzinfo=dt.timezone.utc)
    days_left = (exp - now).days
    if days_left < 0:
        findings.append(f"CERT_EXPIRED:{abs(days_left)}d")
    elif days_left < 30:
        findings.append(f"CERT_EXPIRING_SOON:{days_left}d")

    if expected_host not in san_hosts:
        findings.append(f"SAN_MISMATCH:{expected_host}")
    return findings


def inspect_tls_live(
    host: str, port: int = 443, timeout: float = 3.0
) -> dict:
    """Run verified TLS handshake and return cert fields."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout) as s:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert() or {}
            sans = [
                v for k, v in cert.get("subjectAltName", ())
                if k == "DNS"
            ]
            return {
                "tls_version": ss.version() or "unknown",
                "cipher": (ss.cipher() or ("unknown",))[0],
                "not_after": cert.get("notAfter", ""),
                "san_hosts": sans,
            }


def parse_ports(spec: str) -> list[int]:
    """Parse '18022,18080-18092' into sorted unique ports."""
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.update(range(int(lo), int(hi) + 1))
        elif part:
            out.add(int(part))
    return sorted(p for p in out if 1 <= p <= 65535)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Async TCP banner & TLS posture auditor."
    )
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--ports", default="18020-18095")
    p.add_argument("--concurrency", type=int, default=50)
    args = p.parse_args(argv)

    ports = parse_ports(args.ports)
    hits = asyncio.run(
        scan_ports(args.host, ports, args.concurrency)
    )
    print(f"Host: {args.host} | Open ports: {len(hits)}")
    for h in hits:
        print(
            f"  [OPEN] {h['port']:5d}/{h['proto']:4s} | "
            f"{h['banner']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
