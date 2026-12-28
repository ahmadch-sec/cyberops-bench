# CyberOps Bench & Meridian Python Lab Kit

**100% Offline, Privacy-First Security & CTF Workbench** — Official companion toolkit for *The Practical Cybersecurity Playbook Series* by **Ahmad Husnain**.

- **Launch Live Web App:** https://ahmadch-sec.github.io/cyberops-bench/
- **Privacy Guarantee:** Runs entirely in client-side browser memory. Zero uploads, zero tracking, zero external CDNs.

## Included Tools (CyberOps Bench)
1. **JWT Inspector & Auditor** — Base64url decode + `alg: none` and missing `exp` checks
2. **PowerShell `-ec` & Multi-Decoder** — UTF-16LE Base64, standard Base64, single-byte XOR, Hex, URL
3. **IOC Extractor & Defanger** — Extract IPv4s, URLs, emails, and hashes into defanged SOC Markdown
4. **Offline Binary Magic-Byte & Hex Inspector** — Drag-and-drop SHA-256, header damage checks, and trailing ZIP offset scan
5. **Entropy, Hash ID, `chmod` & CIDR Calculator** — Shannon entropy (bits/char), hash detection, Linux modes, IPv4 subnets
6. **Log Burst Triage** — SSH brute-force ranking and HTTP 403/404 burst checks
7. **AWS IAM Policy Linter** — Wildcards, escalation actions, S3 ARN checks, and `aws:SecureTransport` verification
8. **Field Notes & CTF Flag Verifier** — Structured `notes.md` generator and offline SHA-256 flag checker

## Local Python Lab Quick Start
Requires Python 3.10+ (standard library only, zero `pip` installs):

```bash
python3 setup_meridian_lab.py
