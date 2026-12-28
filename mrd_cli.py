#!/usr/bin/env python3
"""mrd_cli.py — Scope-Enforced CLI Foundation (Ch. 1)."""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import logging
from pathlib import Path

LOG = logging.getLogger("meridian.cli")
NetType = ipaddress.IPv4Network | ipaddress.IPv6Network


def configure_logging(verbose: bool) -> None:
    """Configure structured console logging."""
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(levelname)-5s | %(name)s | %(message)s"
    logging.basicConfig(level=level, format=fmt)


def load_scope(cfg_path: Path) -> dict:
    """Load and validate engagement scope JSON."""
    raw = cfg_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if "authorized_cidrs" not in data:
        raise ValueError("Missing 'authorized_cidrs' key")
    return data


def build_networks(cidrs: list[str]) -> list[NetType]:
    """Parse CIDR strings using strict=False safely."""
    return [
        ipaddress.ip_network(item, strict=False)
        for item in cidrs
    ]


def is_in_scope(target: str, nets: list[NetType]) -> bool:
    """Return True only if target IP falls in allowed nets."""
    try:
        addr = ipaddress.ip_address(target.strip())
    except ValueError:
        LOG.warning("Rejected non-IP target: %s", target)
        return False
    return any(addr in net for net in nets)


def audit_target_file(
    path: Path, nets: list[NetType]
) -> dict[str, list[str]]:
    """Classify each IP line into allowed vs blocked lists."""
    allowed: list[str] = []
    blocked: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        ip = line.strip()
        if not ip or ip.startswith("#"):
            continue
        if is_in_scope(ip, nets):
            allowed.append(ip)
        else:
            blocked.append(ip)
    return {"allowed": allowed, "blocked": blocked}


def build_parser() -> argparse.ArgumentParser:
    """Define CLI arguments with safe, explicit defaults."""
    p = argparse.ArgumentParser(
        prog="mrd_cli",
        description="Meridian scope-enforced CLI foundation.",
    )
    p.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to scope_config.json",
    )
    p.add_argument(
        "--check-scope",
        metavar="IP",
        help="Verify whether one IP is authorized",
    )
    p.add_argument(
        "--targets",
        type=Path,
        help="Audit a newline-delimited IP target file",
    )
    p.add_argument(
        "--unlock-token",
        action="store_true",
        help="Decode lab token after scope verification",
    )
    p.add_argument(
        "--verbose",
        action="store_true",
        help="Enable DEBUG logging output",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose)
    cfg = load_scope(args.config)
    nets = build_networks(cfg["authorized_cidrs"])
    LOG.info("Engagement: %s", cfg.get("engagement", "lab"))

    if args.check_scope:
        ok = is_in_scope(args.check_scope, nets)
        status = "ALLOW" if ok else "DENY"
        print(f"[{status}] {args.check_scope}")
        tok = cfg.get("ctf_token_b64")
        if ok and args.unlock_token and tok:
            raw = base64.b64decode(tok)
            print(f"[FLAG]  {raw.decode('utf-8')}")
        return 0 if ok else 2

    if args.targets:
        res = audit_target_file(args.targets, nets)
        print(f"Allowed ({len(res['allowed'])}): "
              f"{', '.join(res['allowed'])}")
        print(f"Blocked ({len(res['blocked'])}): "
              f"{', '.join(res['blocked'])}")
        return 0

    LOG.error("Specify --check-scope IP or --targets FILE.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
