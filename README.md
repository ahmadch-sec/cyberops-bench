# Book #2 Phase 1 Deliverable: Meridian Python Lab Kit & CyberOps Bench
**Author:** Ahmad Husnain  
**Companion To:** *The Practical Cybersecurity Playbook Series* (Book #1 & Book #2)

## Folder Contents
1. `lab_kit/setup_meridian_lab.py` — 1-command local lab generator (Python 3.10+ stdlib only, zero `pip` packages). Creates 33 deterministic lab files across Chapters 1–12 + Master Capstone.
2. `lab_kit/meridian_mock_server.py` — Localhost-only (`127.0.0.1`) mock SSH, HTTP Staging (Soft-404 + JWT API), and Diagnostic Banner servers for Chapters 4 & 5.
3. `cyberops_bench_web/` — 100% offline, privacy-first 8-tool Web App (ready to open directly in any browser OR host free on GitHub Pages / Cloudflare Pages).
4. `cyberops_bench_extension/` — Ready-to-load Chrome Extension (Manifest V3, zero permissions, zero external network calls).

## Quick Start (3 Steps)
### 1. Generate Your Local Python Lab
```bash
cd lab_kit
python3 setup_meridian_lab.py
```
Optional (for Chapters 4 & 5 live localhost tests):
```bash
python3 meridian_mock_server.py
```

### 2. Test CyberOps Bench Locally or Host Free ($0) on GitHub Pages
- **Local Test:** Double-click `cyberops_bench_web/index.html` in Chrome, Edge, or Firefox (works 100% offline including SHA-256 binary inspection and CTF Flag Verification!).
- **Free GitHub Pages Hosting:** Create a public repo named `cyberops-bench`, upload the files from `cyberops_bench_web/`, go to **Settings → Pages → Deploy from branch (`main` / `root`)**. Your live URL will be `https://<your-username>.github.io/cyberops-bench/`.

### 3. Load as a Chrome Extension (Manifest V3)
1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select the `cyberops_bench_extension` folder.
