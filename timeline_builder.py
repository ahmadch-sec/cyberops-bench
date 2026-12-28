#!/usr/bin/env python3
"""timeline_builder.py — Sigma & UTC Correlator (Ch. 8)."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
from pathlib import Path, PureWindowsPath

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>\S+):\s+(?P<msg>.+)$"
)


def match_sigma_rule(event: dict, rule: dict) -> bool:
    """Evaluate one JSON rule against a Sysmon event."""
    if event.get("EventId") != rule.get("event_id"):
        return False

    parent = str(event.get("ParentImage", "")).lower()
    image = str(event.get("Image", "")).lower()
    cmd = str(event.get("CommandLine", "")).lower()
    target = str(event.get("TargetFilename", "")).lower()

    if "parent_endswith" in rule:
        if not any(
            parent.endswith(x.lower())
            for x in rule["parent_endswith"]
        ):
            return False
    if "image_endswith" in rule:
        if not any(
            image.endswith(x.lower())
            for x in rule["image_endswith"]
        ):
            return False
    if "cmdline_contains_any" in rule:
        if not any(
            x.lower() in cmd
            for x in rule["cmdline_contains_any"]
        ):
            return False
    if "target_contains_any" in rule:
        if not any(
            x.lower() in target
            for x in rule["target_contains_any"]
        ):
            return False
    return True


def normalize_sysmon(
    jsonl_path: Path, rules: list[dict]
) -> tuple[list[dict], list[dict]]:
    """Parse Sysmon JSONL to UTC rows and run Sigma rules."""
    timeline: list[dict] = []
    alerts: list[dict] = []

    for raw in jsonl_path.read_text("utf-8").splitlines():
        if not raw.strip():
            continue
        ev = json.loads(raw)
        ts = dt.datetime.strptime(
            ev["UtcTime"], "%Y-%m-%d %H:%M:%S"
        ).replace(tzinfo=dt.timezone.utc)
        iso_utc = ts.strftime("%Y-%m-%dT%H:%M:%SZ")

        eid = ev.get("EventId")
        if eid == 1:
            par_n = PureWindowsPath(ev["ParentImage"]).name
            img_n = PureWindowsPath(ev["Image"]).name
            detail = f"ProcCreate: {par_n} -> {img_n}"
        elif eid == 3:
            detail = (
                f"NetConn: {ev.get('DestinationIp')}:"
                f"{ev.get('DestinationPort')}"
            )
        elif eid == 11:
            detail = f"FileCreate: {ev.get('TargetFilename')}"
        else:
            detail = f"EventId {eid}"

        timeline.append({
            "ts_utc": iso_utc,
            "host": ev.get("Host", "unknown"),
            "source": f"Sysmon/{eid}",
            "detail": detail,
            "tag": ev.get("Tag", ""),
        })

        for rule in rules:
            if match_sigma_rule(ev, rule):
                alerts.append({
                    "ts_utc": iso_utc,
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "host": ev.get("Host", "unknown"),
                    "tag": ev.get("Tag", ""),
                })
    return timeline, alerts


def normalize_auth_key_events(
    auth_path: Path, year: int = 2026
) -> list[dict]:
    """Extract Accepted SSH logins from Linux auth.log."""
    out: list[dict] = []
    for line in auth_path.read_text("utf-8").splitlines():
        if "Accepted password" not in line:
            continue
        m = SYSLOG_RE.match(line)
        if not m:
            continue
        day = int(m["day"])
        raw = f"{year} {m['mon']} {day:02d} {m['hms']}"
        ts = dt.datetime.strptime(
            raw, "%Y %b %d %H:%M:%S"
        ).replace(tzinfo=dt.timezone.utc)
        out.append({
            "ts_utc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host": m["host"],
            "source": "Linux/sshd",
            "detail": m["msg"],
            "tag": "",
        })
    return out


def render_markdown_report(
    timeline: list[dict], alerts: list[dict]
) -> str:
    """Render unified UTC timeline and alerts as Markdown."""
    rows = sorted(timeline, key=lambda x: x["ts_utc"])
    lines = [
        "# Multi-Host UTC Incident Timeline",
        "",
        "| UTC Timestamp | Host | Source | Event Summary |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['ts_utc']}` | {r['host']} | "
            f"{r['source']} | {r['detail']} |"
        )
    lines.append("")
    lines.append(f"## Sigma Alerts Triggered ({len(alerts)})")
    for a in alerts:
        lines.append(
            f"- **[{a['severity']}] {a['rule_id']}** "
            f"({a['ts_utc']} on `{a['host']}`): {a['title']}"
        )
        if a["tag"]:
            lines.append(f"  - Tag: `{a['tag']}`")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Sigma engine & multi-host UTC timeline."
    )
    p.add_argument("--sysmon", type=Path, required=True)
    p.add_argument("--rules", type=Path, required=True)
    p.add_argument("--auth-log", type=Path)
    p.add_argument("--out-md", type=Path)
    args = p.parse_args(argv)

    rules = json.loads(args.rules.read_text("utf-8"))
    tl, alerts = normalize_sysmon(args.sysmon, rules)
    if args.auth_log:
        tl.extend(normalize_auth_key_events(args.auth_log))

    md = render_markdown_report(tl, alerts)
    if args.out_md:
        args.out_md.write_text(md, encoding="utf-8")
    print(md.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
