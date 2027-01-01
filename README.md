# CyberOps Bench v3.0 & Meridian Security Lab Suite

**100% Offline, Strict-CSP, Zero-Telemetry SOC, Incident Response & CTF Workbench** — Official companion repository for *The Practical Cybersecurity Playbook Series* (Books 1, 2 & 3) by **Ahmad Husnain**.

* **Launch Live Web App (PWA Offline-Capable):** [https://ahmadch-sec.github.io/cyberops-bench/](https://ahmadch-sec.github.io/cyberops-bench/)
* **Privacy & Security Architecture:** Executes exclusively in local browser RAM under strict Content Security Policy (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'`). Zero external CDNs, zero analytics, zero server uploads, zero Chrome extension permissions.

---

## Included Offline Workbench Tools (9 Tabs)

1. **01 — JWT Inspector & Security Auditor:** Decodes JWS & detects 5-part JWE tokens; flags `alg: none`, `HS*` algorithm-confusion risks, `jku`/`x5u` SSRF vectors, `kid` path traversal/SQLi, `exp`/`nbf` validity windows, and recursively scans nested JSON objects for leaked secrets.
2. **02 — PowerShell, `auditd` & Multi-Decoder:** Auto-extracts PowerShell `-ec`/`-Enc` UTF-16LE Base64 from full command lines, supports Base64/Base64url, single-byte XOR + **0x00–0xFF XOR Brute-Forcer**, **Linux `auditd` hex `PROCTITLE`** NUL-delimited `argv` decoding, **Stealth Unicode Tag Block (`U+E0000–U+E007F`) & BiDi X-Ray**, strict Hex, and URL transforms with Output → Input chaining.
3. **03 — IOC Extractor, Defanger & SIEM Exporter:** Extracts URLs (stripping trailing punctuation), IPv4, IPv6, standalone Domains, Emails, CVEs, and MD5/SHA-1/SHA-256/SHA-512 hashes; supports bi-directional **Defang & Refang** and exports pipe-escaped **Markdown**, **KQL + SPL filters**, **JSON**, or plain lists.
4. **04 — Offline Binary Magic-Byte, Entropy, Strings & Hex Inspector:** Drag-and-drop (50 MB RAM guard) + 1-click built-in polyglot demo; computes raw binary SHA-256 (`crypto.subtle` + pure-JS fallback), full-file Shannon entropy (`0–8 bits/byte`), **18+ magic signatures** (including corrupted PNG detection), multi-signature embedded container scan (ZIP/PDF/ELF/GZIP), configurable 64–1024 B hex dump, and printable ASCII strings extraction.
5. **05 — Unicode-Safe Entropy, Hash ID, `chmod` & RFC CIDR Calculator:** Exact Unicode code-point Shannon entropy, modern password/digest hash identification (Argon2id, bcrypt, scrypt, `$6$`/`$y$`, NTLM/MD5/SHA), 4-digit Linux `chmod` with **SUID/SGID/Sticky** & live octal sync, and **RFC 1918 / RFC 5737 / RFC 3927 IMDS** CIDR math.
6. **06 — Log Burst & Book 3 JSONL SOC Triage:** Time-ordered SSH brute-force compromise detection (IPv4 & IPv6), Nginx/Apache HTTP 4xx/5xx burst triage, and native Book 3 JSONL support (`shift_311_queue.jsonl` IOC-hit pre-triage + `dc01_security_kerberos.jsonl` `4625`/`4769` breakdown).
7. **07 — AWS IAM Policy Linter (Researcher Grade):** Pretty-printer + audits for wildcards, **`NotAction`/`NotResource` bypasses**, public `Principal: "*"`, 20+ privilege-escalation actions, S3 bare-bucket vs. object-ARN bugs, and scoped `aws:SecureTransport` HTTPS-only enforcement.
8. **08 — Incident Reports & Trilogy 24-Flag Verifier:** Verifies all **24 flags** (**13 Book 2 Python** + **11 Book 3 SOC & IR**) locally via SHA-256 with zero plaintext spoilers, book filter pills, JSON progress export/import, and **SANS PICERL**, **4-Line Escalation BLUF**, and **CTF `notes.md`** Markdown templates.
9. **09 — SOC Bitmask, Epoch UTC, Zeek CV & AI X-Ray (Book 3):** Sysmon EventId 10 LSASS `GrantedAccess` bitmask decoder (`0x1010` vs. `0x1400`), Unix Epoch ↔ ISO-8601 UTC converter, Zeek per-tuple C2 Jitter `CV = s / x̄` calculator (`TICKET-308` sample), and AI SOC Prompt-Injection & Stealth Unicode X-Ray (`TICKET-310` byte-exact sample + sanitized downstream working copy).

---

## Local Python Lab Generators & Automated Test Suites

Requires **Python 3.10+** (standard library only — zero `pip` installs):

### Book 2 — Python for Cybersecurity Lab & 28 Unit Tests
```bash
python3 setup_meridian_lab.py
python3 meridian_sec.py --lab meridian_py_lab
python3 -m unittest discover -p "test_ch*.py" -v
```

### Book 3 — SOC Analyst & Incident Response 11-Case Lab & 14 Unit Tests
```bash
python3 setup_soc_cases.py --out ~/meridian_soc_lab
PYTHONPATH=. python3 -m unittest discover -s tests -p "test_soc*.py" -v
```

### CyberOps Bench v3.0 Web App Security, CSP, JS & 24-Flag Audit Tests
```bash
PYTHONPATH=. python3 -m unittest discover -s tests -p "test_cyberops*.py" -v
```

---

## Install as Offline Chrome Extension (Manifest V3, Zero Permissions)

1. Click the green **Code** button above → **Download ZIP**, then extract the folder locally.
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top-right).
4. Click **Load unpacked** and select the extracted `cyberops-bench` folder.
5. Pin **CyberOps Bench** to your toolbar and launch all 9 tools 100% offline.

*(Keyboard shortcuts: `Alt+1` through `Alt+9` switch tools; `Ctrl+Enter` executes the active tool.)*
