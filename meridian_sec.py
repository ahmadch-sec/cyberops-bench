#!/usr/bin/env python3
"""meridian_sec.py — Unified Capstone Correlator (Ch. 12)."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

from ai_guard import run_suite
from auth_hunter import detect_ssh_bursts
from byte_carver import (
    repair_png_signature,
    verify_png_chunks,
)
from iam_audit import (
    audit_cloudtrail,
    audit_cve_inventory,
    audit_iam_policy,
)
from phish_triage import analyze_eml
from timeline_builder import normalize_sysmon


def run_capstone(lab_root: Path) -> dict:
    """Correlate all 5 UTC incident stages end-to-end."""
    man_p = (
        lab_root
        / "capstone_incident"
        / "incident_manifest.json"
    )
    man = json.loads(man_p.read_text("utf-8"))

    # Stage 1: Linux SSH brute-force & compromise (web01)
    auth_lines = (
        lab_root / "ch07_log_detection/web01_auth.log"
    ).read_text("utf-8").splitlines()
    ssh = detect_ssh_bursts(auth_lines, 90, 10)
    s1_ok = len(ssh["compromises"]) == 1

    # Stage 2: Phishing .eml + Stage-2 XOR (merid1an-pay)
    eml = analyze_eml(
        lab_root / "ch09_phishing_decoder/invoice_alert.eml"
    )
    s2_ok = "SPF_FAIL" in eml["flags"] and bool(
        eml["stage2_decoded"]
    )

    # Stage 3: Windows Sysmon Sigma correlation (win-ws01)
    d8 = lab_root / "ch08_sigma_timeline"
    rules = json.loads(
        (d8 / "detection_rules.json").read_text("utf-8")
    )
    _, s_alerts = normalize_sysmon(
        d8 / "win_ws01_sysmon.jsonl", rules
    )
    s3_ok = len(s_alerts) == 2

    # Stage 4: Binary PNG repair + offset 48210 carve
    raw_ev = (
        lab_root / "ch10_binary_forensics/evidence_01.dat"
    ).read_bytes()
    fixed, repaired = repair_png_signature(raw_ev)
    bmeta = verify_png_chunks(fixed)
    s4_ok = repaired and bmeta["iend_end_offset"] == 48210

    # Stage 5: AI Guardrails + IAM Escalation + CVE Backport
    d11 = lab_root / "ch11_ai_guardrails"
    ai = run_suite(d11 / "prompt_injection_suite.json")
    d12 = lab_root / "ch12_cloud_cve"
    vuln_p = d12 / "iam_policy_vulnerable.json"
    iam_pol = json.loads(vuln_p.read_text("utf-8"))
    iam_hits = audit_iam_policy(iam_pol)
    cve = audit_cve_inventory(d12 / "cve_inventory.json")
    ct = audit_cloudtrail(d12 / "cloudtrail_audit.jsonl")
    unpatched = [
        h["host"] for h in cve["hosts"]
        if h["status"] == "VULNERABLE"
    ]
    s5_ok = (
        ai["passed"] == 5
        and any(h["rule"] == "IAM_PRIV_ESC" for h in iam_hits)
        and unpatched == ["app02"]
        and len(ct) == 3
    )

    all_ok = all((s1_ok, s2_ok, s3_ok, s4_ok, s5_ok))
    master_flag = ""
    if all_ok:
        raw_f = base64.b64decode(man["master_flag_b64"])
        master_flag = raw_f.decode("utf-8")

    return {
        "incident_id": man["incident_id"],
        "rogue_ip": man["rogue_ip"],
        "stages": {
            "1_ssh_web01": s1_ok,
            "2_phish_eml": s2_ok,
            "3_sysmon_sigma": s3_ok,
            "4_binary_carve": s4_ok,
            "5_ai_iam_cve_ct": s5_ok,
        },
        "unpatched_hosts": unpatched,
        "master_flag": master_flag,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Unified meridian-sec Capstone CLI."
    )
    p.add_argument("--lab", type=Path, required=True)
    args = p.parse_args(argv)

    rep = run_capstone(args.lab)
    unp = ", ".join(rep["unpatched_hosts"])
    print(f"=== MASTER CAPSTONE ({rep['incident_id']}) ===")
    print(f"Rogue Actor IP  : {rep['rogue_ip']}")
    print(f"Unpatched Hosts : {unp}")
    for stage, ok in rep["stages"].items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {stage}")
    if rep["master_flag"]:
        print(f"[MASTER FLAG] {rep['master_flag']}")
    return 0 if rep["master_flag"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
