"use strict";

/* ============================================================================
   CyberOps Bench — Pure Client-Side Offline Security Toolkit
   Companion to: The Practical Cybersecurity Playbook Series (by Ahmad Husnain)
   Strict MV3 CSP compliant (no eval, no inline scripts, zero network requests)
   ============================================================================ */

const FLAG_REGISTRY = [
  {
    "id": "ch01",
    "label": "Ch. 1 \u2014 CLI Scope Verification",
    "sha256": "fe48732d110dd9f06deb53e1af48c7aa06e7e6a060e15f6affd59f3654a95807"
  },
  {
    "id": "ch02",
    "label": "Ch. 2 \u2014 Shannon Entropy Secret Audit",
    "sha256": "d09659c08ae0946c9a976a4337e7439d01b26edea21cf50a4b1de2a7eba9a42d"
  },
  {
    "id": "ch03",
    "label": "Ch. 3 \u2014 50k JSONL Stream Anomaly",
    "sha256": "10e2f3ebb3f38b503f9d282bb4835fe1ee933d5357bb31071774932153100086"
  },
  {
    "id": "ch04",
    "label": "Ch. 4 \u2014 Async Banner Grab (Port 18090)",
    "sha256": "f74e5312ddc89d2dec1d7bcc02125baf65197a146409594acbc0d9df91b1df10"
  },
  {
    "id": "ch05",
    "label": "Ch. 5 \u2014 Soft-404 Calibrated Staging Leak",
    "sha256": "7430e27870ea75b7081e929eedbc94c1ca7bb6caf84493545d3508bbfef022b0"
  },
  {
    "id": "ch06",
    "label": "Ch. 6 \u2014 AST Static Security Scanner",
    "sha256": "13f1fface1b992c0a0f62cff6b6a955c21afe55700bbd0993a18ba8322357792"
  },
  {
    "id": "ch07",
    "label": "Ch. 7 \u2014 Sliding-Window Brute-Force",
    "sha256": "76557501ec0001674795e129c2034d6b1da69a7fb5976e2f51d8bbf990c2f640"
  },
  {
    "id": "ch08",
    "label": "Ch. 8 \u2014 UTC Multi-Host Sysmon Correlator",
    "sha256": "5315bbc3597398b3e08ec0c29f8ef381d1c34e97be9545410a81b5138ab61c52"
  },
  {
    "id": "ch09",
    "label": "Ch. 9 \u2014 Phishing .eml & XOR+UTF16LE Decode",
    "sha256": "3b9018808192afc678c9c1ca707e0e5a793fec56bdf3da56b68c90135eecf3a0"
  },
  {
    "id": "ch10",
    "label": "Ch. 10 \u2014 PNG CRC32 Repair & ZIP Carve",
    "sha256": "b50684ebae0f734cd0a076c68ed4a353b0d802d9538d960697698b62fe896760"
  },
  {
    "id": "ch11",
    "label": "Ch. 11 \u2014 AI/LLM Guardrail 5/5 Suite",
    "sha256": "e2536ec0941115a8bb5646b644068d7c0426707754211885fd9b59267f1a60ce"
  },
  {
    "id": "ch12",
    "label": "Ch. 12 \u2014 AWS IAM Graph & USN-6859-1",
    "sha256": "cec6acec9d25626f261e91c26b1b0e216dc430c59b142ba43dd170b407d23eef"
  },
  {
    "id": "capstone",
    "label": "Master Capstone \u2014 Full-Chain Operator",
    "sha256": "89c014b6bc20439cee775de92ebd882e860b263a846f06e59bb8a09704b6dcd1"
  }
];

const TAB_META = {
  jwt:     ["01. JWT Inspector & Security Auditor", "Decode Base64url JWT headers/payloads offline and detect alg:none, missing exp, or leaked secrets."],
  decode:  ["02. PowerShell -ec & Multi-Decoder", "Convert Windows UTF-16LE Base64 payloads, standard Base64, single-byte XOR, Hex, and URL encodings."],
  ioc:     ["03. IOC Extractor & SOC Defanger", "Extract IPv4 addresses, URLs, domains, emails, and hashes from raw text and export defanged Markdown."],
  binary:  ["04. Offline Binary Magic-Byte & Hex Inspector", "Inspect SHA-256, raw hex headers, corrupted PNG signatures, and appended ZIP offsets in browser RAM."],
  entropy: ["05. Entropy, Hash ID, chmod & CIDR Calculator", "Measure Shannon entropy (bits/char), identify password hash formats, compute Linux modes and IPv4 subnets."],
  logs:    ["06. Quick Log Burst Triage", "Rank top offending SSH IPs (resilient to invalid-user column shifts) and spot HTTP 404/403 scan bursts."],
  iam:     ["07. AWS IAM Policy Linter", "Audit IAM JSON for wildcard actions, privilege-escalation paths, S3 ARN mistakes, and missing TLS Deny."],
  flags:   ["08. Field Notes & Offline CTF Flag Verifier", "Generate structured notes.md engagement sheets and verify Book #2 CTF flags via local SHA-256."]
};

/* ---------------- PURE-JS SHA-256 (Works on file://, https://, and Chrome Extensions!) ---------------- */
function sha256Bytes(bytes) {
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  const H = new Uint32Array([
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
  ]);
  const l = bytes.length;
  const bitLen = l * 8;
  const paddedLen = (((l + 9) + 63) >> 6) << 6;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[l] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const W = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((W[i-15] >>> 7) | (W[i-15] << 25)) ^ ((W[i-15] >>> 18) | (W[i-15] << 14)) ^ (W[i-15] >>> 3);
      const s1 = ((W[i-2] >>> 17) | (W[i-2] << 15)) ^ ((W[i-2] >>> 19) | (W[i-2] << 13)) ^ (W[i-2] >>> 10);
      W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return Array.from(H).map(x => x.toString(16).padStart(8, "0")).join("");
}

function sha256Text(str) {
  return sha256Bytes(new TextEncoder().encode(str));
}

function escHtml(s) {
  return String(s).replace(/[&<>"']/g, m => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[m]));
}

function mkAlert(cls, msg) {
  return `<div class="alert alert-${cls}">${escHtml(msg)}</div>`;
}

/* ---------------- NAVIGATION & THEME ---------------- */
function initNav() {
  const navBtns = document.querySelectorAll(".nav-btn");
  navBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      navBtns.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      document.getElementById("tab-" + tab).classList.add("active");
      document.getElementById("pageTitle").textContent = TAB_META[tab][0];
      document.getElementById("pageDesc").textContent = TAB_META[tab][1];
    });
  });

  const toggle = document.getElementById("themeToggle");
  toggle.addEventListener("click", () => {
    document.body.classList.toggle("light-theme");
    toggle.textContent = document.body.classList.contains("light-theme")
      ? "Switch to Dark Theme"
      : "Switch to Light Theme";
  });
}

/* ---------------- 01. JWT INSPECTOR ---------------- */
function b64UrlDecodeToStr(seg) {
  let s = seg.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8").decode(bytes);
}

function runJwtAnalyze() {
  const raw = document.getElementById("jwtInput").value.trim().replace(/^Bearer\s+/i, "");
  const fBox = document.getElementById("jwtFindings");
  const hOut = document.getElementById("jwtHeader");
  const pOut = document.getElementById("jwtPayload");
  fBox.innerHTML = "";
  if (!raw) { hOut.textContent = "{}"; pOut.textContent = "{}"; return; }

  const parts = raw.split(".");
  if (parts.length !== 3) {
    fBox.innerHTML = mkAlert("danger", "Invalid JWT structure: expected exactly 3 dot-separated Base64url segments.");
    return;
  }
  try {
    const hdr = JSON.parse(b64UrlDecodeToStr(parts[0]));
    const pay = JSON.parse(b64UrlDecodeToStr(parts[1]));
    hOut.textContent = JSON.stringify(hdr, null, 2);
    pOut.textContent = JSON.stringify(pay, null, 2);

    const alerts = [];
    const alg = String(hdr.alg || "").toLowerCase();
    if (!alg || alg === "none") {
      alerts.push(mkAlert("danger", "CRITICAL: JWT uses unsigned algorithm (alg: none). Server must reject unsigned tokens."));
    } else {
      alerts.push(mkAlert("ok", `Signing algorithm declared: ${hdr.alg} (remember: JWS is signed, NOT encrypted).`));
    }
    if (!parts[2]) {
      alerts.push(mkAlert("danger", "CRITICAL: Empty signature segment detected."));
    }
    if (typeof pay.exp === "undefined") {
      alerts.push(mkAlert("warn", "WARNING: Missing 'exp' (expiration) claim — token may live indefinitely if stolen."));
    } else {
      const expDate = new Date(pay.exp * 1000).toISOString();
      alerts.push(mkAlert(pay.exp * 1000 < Date.now() ? "warn" : "ok", `Token expiration (exp): ${expDate}`));
    }
    const sensitive = Object.keys(pay).filter(k => /(pass|secret|api_key|token|ssn)/i.test(k));
    if (sensitive.length) {
      alerts.push(mkAlert("danger", `HIGH: Sensitive-looking claim names found in plaintext payload: ${sensitive.join(", ")}`));
    }
    fBox.innerHTML = alerts.join("");
  } catch (e) {
    fBox.innerHTML = mkAlert("danger", "Failed to decode JWT JSON: " + e.message);
  }
}

/* ---------------- 02. POWERSHELL & MULTI-DECODER ---------------- */
function runDecoder() {
  const mode = document.getElementById("decMode").value;
  const inp = document.getElementById("decInput").value;
  const out = document.getElementById("decOutput");
  try {
    if (mode === "ps_dec") {
      const clean = inp.replace(/\s+/g, "");
      const bin = atob(clean);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      out.textContent = new TextDecoder("utf-16le").decode(bytes);
    } else if (mode === "ps_enc") {
      const bytes = new Uint8Array(inp.length * 2);
      for (let i = 0; i < inp.length; i++) {
        const code = inp.charCodeAt(i);
        bytes[i * 2] = code & 0xFF;
        bytes[i * 2 + 1] = (code >> 8) & 0xFF;
      }
      let bin = "";
      bytes.forEach(b => { bin += String.fromCharCode(b); });
      out.textContent = btoa(bin);
    } else if (mode === "b64_dec") {
      const clean = inp.replace(/\s+/g, "");
      const bin = atob(clean);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      out.textContent = new TextDecoder("utf-8").decode(bytes);
    } else if (mode === "b64_enc") {
      const bytes = new TextEncoder().encode(inp);
      let bin = "";
      bytes.forEach(b => { bin += String.fromCharCode(b); });
      out.textContent = btoa(bin);
    } else if (mode === "xor_b64") {
      const keyVal = parseInt(document.getElementById("xorKey").value.trim(), 16);
      if (Number.isNaN(keyVal) || keyVal < 0 || keyVal > 255) throw new Error("XOR key must be 00-FF hex");
      const clean = inp.replace(/\s+/g, "");
      const bin = atob(clean);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i) ^ keyVal;
      out.textContent = new TextDecoder("utf-8").decode(bytes);
    } else if (mode === "hex_dec") {
      const clean = inp.replace(/[^0-9a-fA-F]/g, "");
      if (clean.length % 2 !== 0) throw new Error("Hex string must have even length");
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
      out.textContent = new TextDecoder("utf-8").decode(bytes);
    } else if (mode === "url_dec") {
      out.textContent = decodeURIComponent(inp);
    }
  } catch (e) {
    out.textContent = "Error: " + e.message;
  }
}

/* ---------------- 03. IOC EXTRACTOR & DEFANGER ---------------- */
function defang(s) {
  return s.replace(/^http/i, "hxxp").replace(/\./g, "[.]").replace(/@/g, "[@]");
}

function runIocExtract() {
  const txt = document.getElementById("iocInput").value;
  const rows = [];
  const seen = new Set();
  const add = (type, val) => {
    const k = type + "|" + val;
    if (!seen.has(k)) { seen.add(k); rows.push([type, defang(val)]); }
  };

  (txt.match(/https?:\/\/[^\s"'<>]+/gi) || []).forEach(u => add("URL", u));
  (txt.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []).forEach(ip => add("IPv4", ip));
  (txt.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []).forEach(em => add("Email", em));
  (txt.match(/\b[a-fA-F0-9]{64}\b/g) || []).forEach(h => add("SHA-256", h));
  (txt.match(/\b[a-fA-F0-9]{32}\b/g) || []).forEach(h => add("MD5", h));

  if (!rows.length) {
    document.getElementById("iocOutput").textContent = "No IPv4, URL, Email, MD5, or SHA-256 indicators detected.";
    return;
  }
  const md = [
    "| Indicator Type | Defanged Value |",
    "| :--- | :--- |",
    ...rows.map(([t, v]) => `| ${t} | \`${v}\` |`)
  ].join("\n");
  document.getElementById("iocOutput").textContent = md;
}

/* ---------------- 04. BINARY MAGIC-BYTE & HEX INSPECTOR ---------------- */
function detectMagic(u8) {
  const hex = (start, len) => Array.from(u8.slice(start, start + len)).map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  const h8 = hex(0, 8);
  const alerts = [];
  let fmt = "Unknown / Raw Data";
  if (h8 === "89504E470D0A1A0A") fmt = "PNG Image (Valid 8-byte signature)";
  else if (h8.startsWith("000000000D0A1A0A")) {
    fmt = "CORRUPTED PNG Image (First 4 magic bytes zeroed; bytes 4-7 match PNG!)";
    alerts.push(mkAlert("warn", "Header Damage Detected: Replace bytes 0x00-0x03 with 89 50 4E 47 (conv=notrunc)."));
  }
  else if (h8.startsWith("FFD8FF")) fmt = "JPEG Image";
  else if (h8.startsWith("255044462D")) fmt = "PDF Document (%PDF-)";
  else if (h8.startsWith("504B0304")) fmt = "ZIP / DOCX / JAR Archive (PK..)";
  else if (h8.startsWith("1F8B08")) fmt = "GZIP Archive";
  else if (h8.startsWith("7F454C46")) fmt = "Linux ELF Executable (.ELF)";
  else if (h8.startsWith("4D5A")) fmt = "Windows PE / EXE (MZ)";
  else if (hex(4, 4) === "66747970") fmt = "MP4 / MOV ISO Base Media (ftyp at offset 4)";

  const embedded = [];
  for (let i = 16; i < u8.length - 4; i++) {
    if (u8[i] === 0x50 && u8[i+1] === 0x4B && u8[i+2] === 0x03 && u8[i+3] === 0x04) {
      embedded.push(`ZIP Archive (PK..) at decimal offset ${i} (0x${i.toString(16).toUpperCase()})`);
      if (embedded.length >= 5) break;
    }
  }
  if (embedded.length) {
    alerts.push(mkAlert("danger", "Embedded Container Found: " + embedded.join(" | ")));
  }
  return { fmt, embedded, alerts };
}

function formatHexDump(u8, limit = 64) {
  const lines = [];
  const end = Math.min(u8.length, limit);
  for (let off = 0; off < end; off += 8) {
    const slice = u8.slice(off, Math.min(off + 8, end));
    const hexPart = Array.from(slice).map(b => b.toString(16).padStart(2, "0")).join(" ").padEnd(23, " ");
    const ascPart = Array.from(slice).map(b => (b >= 32 && b <= 126) ? String.fromCharCode(b) : ".").join("");
    lines.push(`${off.toString(16).padStart(8, "0")}: ${hexPart}  ${ascPart}`);
  }
  return lines.join("\n");
}

function inspectBinaryFile(file) {
  const reader = new FileReader();
  reader.onload = () => {
    const u8 = new Uint8Array(reader.result);
    const hash = sha256Bytes(u8);
    const { fmt, embedded, alerts } = detectMagic(u8);
    document.getElementById("binAlerts").innerHTML = alerts.join("");
    document.getElementById("binMeta").textContent = [
      `Filename     : ${file.name}`,
      `Byte Size    : ${u8.length.toLocaleString()} bytes`,
      `SHA-256      : ${hash}`,
      `Detected Type: ${fmt}`,
      `Embedded Hits: ${embedded.length ? embedded.join("; ") : "None detected"}`
    ].join("\n");
    document.getElementById("binHex").textContent = formatHexDump(u8, 64);
  };
  reader.readAsArrayBuffer(file);
}

/* ---------------- 05. ENTROPY, HASH ID, CHMOD & CIDR ---------------- */
function calcEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let ent = 0;
  for (const k in freq) {
    const p = freq[k] / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function identifyHash(s) {
  if (/^\$argon2id\$/.test(s)) return "Argon2id (Recommended modern password hash)";
  if (/^\$2[aby]\$\d{2}\$.{53}$/.test(s)) return "bcrypt (60 chars — Acceptable if cost >= 10)";
  if (/^[a-fA-F0-9]{32}$/.test(s)) return "MD5 (32 hex — WEAK for passwords)";
  if (/^[a-fA-F0-9]{40}$/.test(s)) return "SHA-1 (40 hex — WEAK for passwords)";
  if (/^[a-fA-F0-9]{64}$/.test(s)) return "SHA-256 (64 hex — Fast digest; unsuitable alone for passwords)";
  if (/^[a-fA-F0-9]{128}$/.test(s)) return "SHA-512 (128 hex)";
  return "Not a standard hash format (likely an API key, token, or plaintext string)";
}

function runEntropyAndHash() {
  const val = document.getElementById("entInput").value.trim();
  const out = document.getElementById("entOutput");
  if (!val) { out.textContent = "Enter a token or hash above."; return; }
  const ent = calcEntropy(val);
  const verdict = ent >= 4.5 ? "HIGH ENTROPY (Likely Secret / API Key)" : ent >= 3.5 ? "MEDIUM ENTROPY" : "LOW ENTROPY (Normal config text)";
  out.textContent = [
    `Length          : ${val.length} characters`,
    `Shannon Entropy : ${ent.toFixed(4)} bits/char`,
    `Entropy Verdict : ${verdict}`,
    `Hash Format     : ${identifyHash(val)}`,
    `SHA-256 Digest  : ${sha256Text(val)}`
  ].join("\n");
}

function runCidrCalc() {
  const raw = document.getElementById("cidrInput").value.trim();
  const out = document.getElementById("cidrOutput");
  const m = raw.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m) { out.textContent = "Invalid IPv4 CIDR format (example: 10.10.20.0/24)."; return; }
  const octs = [1,2,3,4].map(i => Number(m[i]));
  const prefix = Number(m[5]);
  if (octs.some(o => o < 0 || o > 255) || prefix < 0 || prefix > 32) {
    out.textContent = "Invalid IPv4 octets or prefix (0-32)."; return;
  }
  const ipNum = ((octs[0]<<24) | (octs[1]<<16) | (octs[2]<<8) | octs[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  const net = (ipNum & mask) >>> 0;
  const bcast = (net | (~mask >>> 0)) >>> 0;
  const toIp = n => [(n>>>24)&255, (n>>>16)&255, (n>>>8)&255, n&255].join(".");
  const total = Math.pow(2, 32 - prefix);
  const usable = prefix >= 31 ? total : Math.max(0, total - 2);
  const isRfc1918 = octs[0] === 10 || (octs[0] === 172 && octs[1] >= 16 && octs[1] <= 31) || (octs[0] === 192 && octs[1] === 168);
  out.textContent = [
    `Network Address : ${toIp(net)}/${prefix}`,
    `Subnet Mask     : ${toIp(mask)}`,
    `Broadcast       : ${toIp(bcast)}`,
    `Usable Range    : ${prefix >= 31 ? toIp(net) + " - " + toIp(bcast) : toIp(net+1) + " - " + toIp(bcast-1)}`,
    `Usable Hosts    : ${usable.toLocaleString()}`,
    `RFC 1918 Lab?   : ${isRfc1918 ? "YES (Safe Private Subnet)" : "NO (Public/Special Range)"}`
  ].join("\n");
}

function updateChmod() {
  const sum = role => Array.from(document.querySelectorAll(`.cm-bit[data-role="${role}"]:checked`)).reduce((a, b) => a + Number(b.value), 0);
  const u = sum("u"), g = sum("g"), o = sum("o");
  const sym = n => ((n&4)?"r":"-") + ((n&2)?"w":"-") + ((n&1)?"x":"-");
  const octal = `${u}${g}${o}`;
  let note = "Balanced permissions.";
  if (octal === "600") note = "BEST PRACTICE for SSH keys and secret .env files (Owner-Only).";
  else if (o & 2) note = "CRITICAL RISK: World-writable by Others! Never leave files/dirs world-writable.";
  else if (o & 4) note = "WARNING: Readable by Others (every local user) — unsafe for credentials.";
  document.getElementById("chmodOutput").textContent =
    `Octal Mode    : ${octal}\nSymbolic Mode : -${sym(u)}${sym(g)}${sym(o)}\nCommand       : chmod ${octal} <file>\nSecurity Note : ${note}`;
}

/* ---------------- 06. QUICK LOG BURST TRIAGE ---------------- */
function runLogTriage() {
  const lines = document.getElementById("logInput").value.split(/\r?\n/).filter(Boolean);
  const failCounts = {};
  const accepted = [];
  const http4xx = {};

  for (const ln of lines) {
    if (/Failed password/i.test(ln)) {
      const m = ln.match(/from\s+([0-9.]+)/);
      if (m) failCounts[m[1]] = (failCounts[m[1]] || 0) + 1;
    } else if (/Accepted\s+(?:password|publickey)/i.test(ln)) {
      const m = ln.match(/Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+([0-9.]+)/);
      if (m) accepted.push({ method: m[1], user: m[2], ip: m[3], line: ln });
    }
    const hm = ln.match(/^([0-9.]+)\s+.*"\s+(403|404)\s+/);
    if (hm) http4xx[hm[1]] = (http4xx[hm[1]] || 0) + 1;
  }

  const alerts = [];
  const sortedFails = Object.entries(failCounts).sort((a, b) => b[1] - a[1]);
  for (const [ip, cnt] of sortedFails) {
    if (cnt >= 5) {
      const comp = accepted.find(a => a.ip === ip);
      if (comp) {
        alerts.push(mkAlert("danger", `CONFIRMED COMPROMISE: ${ip} had ${cnt} failed SSH attempts followed by Accepted ${comp.method} for '${comp.user}'!`));
      } else {
        alerts.push(mkAlert("warn", `SSH BRUTE-FORCE BURST: ${ip} generated ${cnt} failed logins.`));
      }
    }
  }
  for (const [ip, cnt] of Object.entries(http4xx)) {
    if (cnt >= 10) alerts.push(mkAlert("warn", `WEB SCAN BURST: ${ip} triggered ${cnt} HTTP 403/404 responses.`));
  }
  document.getElementById("logAlerts").innerHTML = alerts.join("") || mkAlert("ok", "No high-volume brute-force or scan bursts detected in pasted lines.");

  const barsEl = document.getElementById("logBars");
  const maxVal = sortedFails.length ? sortedFails[0][1] : 1;
  barsEl.innerHTML = sortedFails.slice(0, 8).map(([ip, cnt]) =>
    `<div class="bar-row"><div>${escHtml(ip)} — ${cnt} failed logins</div><div class="bar-track"><div class="bar-fill" style="width:${Math.round(cnt/maxVal*100)}%"></div></div></div>`
  ).join("");

  document.getElementById("logSummary").textContent = [
    `Lines Parsed     : ${lines.length}`,
    `Unique Failed IPs: ${sortedFails.length}`,
    `Accepted Logins  : ${accepted.length}`,
    ...accepted.map(a => `  -> Accepted ${a.method} for ${a.user} from ${a.ip}`)
  ].join("\n");
}

/* ---------------- 07. AWS IAM POLICY LINTER ---------------- */
function runIamLint() {
  const box = document.getElementById("iamFindings");
  let doc;
  try {
    doc = JSON.parse(document.getElementById("iamInput").value);
  } catch (e) {
    box.innerHTML = mkAlert("danger", "Invalid JSON: " + e.message);
    return;
  }
  const stmts = Array.isArray(doc.Statement) ? doc.Statement : (doc.Statement ? [doc.Statement] : []);
  const findings = [];
  let hasTlsDeny = false;
  const escActions = new Set(["iam:attachuserpolicy","iam:putuserpolicy","iam:createaccesskey","iam:passrole","iam:attachrolepolicy","iam:*","*"]);

  for (const st of stmts) {
    const sid = st.Sid || "(no Sid)";
    const eff = String(st.Effect || "");
    const acts = (Array.isArray(st.Action) ? st.Action : [st.Action]).filter(Boolean).map(String);
    const res = (Array.isArray(st.Resource) ? st.Resource : [st.Resource]).filter(Boolean).map(String);

    if (eff === "Deny" && st.Condition && st.Condition.Bool && String(st.Condition.Bool["aws:SecureTransport"]) === "false") {
      hasTlsDeny = true;
    }
    if (eff === "Allow") {
      for (const a of acts) {
        const al = a.toLowerCase();
        if (al === "*" || al.endsWith(":*")) {
          findings.push(mkAlert("danger", `[CRITICAL] ${sid}: Wildcard action '${a}' violates least privilege.`));
        }
        if (escActions.has(al)) {
          findings.push(mkAlert("danger", `[CRITICAL] ${sid}: Privilege-escalation action '${a}' allows IAM self-promotion.`));
        }
        for (const r of res) {
          if (r === "*") {
            findings.push(mkAlert("danger", `[HIGH] ${sid}: Unscoped Resource '*' paired with '${a}'.`));
          }
          if ((al === "s3:getobject" || al === "s3:putobject") && /^arn:aws:s3:::[^/]+$/.test(r)) {
            findings.push(mkAlert("warn", `[ARN BUG] ${sid}: Object action '${a}' applied to bare bucket ARN '${r}' (needs /* or /prefix/*).`));
          }
          if (al === "s3:listbucket" && /^arn:aws:s3:::[^/]+\//.test(r)) {
            findings.push(mkAlert("warn", `[ARN BUG] ${sid}: Bucket action 's3:ListBucket' applied to object ARN '${r}' (use bare bucket ARN + s3:prefix Condition).`));
          }
        }
      }
    }
  }
  if (!hasTlsDeny) {
    findings.push(mkAlert("warn", "[MEDIUM] Missing Explicit Deny enforcing aws:SecureTransport = true (HTTPS-only)."));
  }
  box.innerHTML = findings.length
    ? findings.join("")
    : mkAlert("ok", "PASS: Policy follows least-privilege scoping, clean S3 ARNs, and enforces TLS!");
}

/* ---------------- 08. CTF FLAG VERIFIER & NOTES.MD ---------------- */
function getSolvedSet() {
  try { return new Set(JSON.parse(localStorage.getItem("cyberops_solved_v1") || "[]")); }
  catch (_) { return new Set(); }
}
function saveSolvedSet(s) {
  try { localStorage.setItem("cyberops_solved_v1", JSON.stringify(Array.from(s))); } catch (_) {}
}

function renderFlagGrid() {
  const solved = getSolvedSet();
  const el = document.getElementById("flagGrid");
  el.innerHTML = FLAG_REGISTRY.map(item => {
    const ok = solved.has(item.id);
    return `<div class="flag-chip ${ok ? "solved" : ""}"><span>${escHtml(item.label)}</span><span>${ok ? "SOLVED" : "LOCKED"}</span></div>`;
  }).join("");
}

function verifyFlag() {
  const raw = document.getElementById("flagInput").value.trim();
  const fb = document.getElementById("flagFeedback");
  if (!raw) { fb.innerHTML = mkAlert("warn", "Paste a FLAG{...} string first."); return; }
  const digest = sha256Text(raw);
  const match = FLAG_REGISTRY.find(item => item.sha256 === digest);
  if (match) {
    const solved = getSolvedSet();
    solved.add(match.id);
    saveSolvedSet(solved);
    renderFlagGrid();
    fb.innerHTML = mkAlert("ok", `VERIFIED! Unlocked ${match.label} (${solved.size} / ${FLAG_REGISTRY.length} completed).`);
  } else {
    fb.innerHTML = mkAlert("danger", "No match. Check spelling, capitalization, and braces: FLAG{...}");
  }
}

function generateNotes() {
  const host = document.getElementById("noteHost").value.trim() || "target.meridian.internal";
  const scope = document.getElementById("noteScope").value.trim() || "10.10.20.0/24";
  const today = new Date().toISOString().slice(0, 10);
  const md = [
    `# Target: ${host}`,
    `- **Date (UTC):** ${today}`,
    `- **Authorized Scope:** ${scope}`,
    "",
    "## 1. Open Ports & Services",
    "| Port | Protocol | Service / Banner | Verified? |",
    "| :--- | :--- | :--- | :--- |",
    "| 22 | tcp | OpenSSH 9.6p1 | [ ] |",
    "",
    "## 2. Credentials, Tokens & Artifacts",
    "| User / Key | Artifact / Hash | Source Path | Impact |",
    "| :--- | :--- | :--- | :--- |",
    "| | | | |",
    "",
    "## 3. UTC Timeline & Root Cause",
    "- `HH:MM:SS UTC` — Initial observation",
    "",
    "## 4. Blue Team Remediation & Detection",
    "- [ ] Configuration / code fix verified",
    "- [ ] SIEM / log detection rule documented"
  ].join("\n");
  document.getElementById("noteOutput").textContent = md;
}

/* ---------------- WIRE ALL EVENTS ---------------- */
document.addEventListener("DOMContentLoaded", () => {
  initNav();

  document.getElementById("btnJwtAnalyze").addEventListener("click", runJwtAnalyze);
  document.getElementById("btnJwtSample").addEventListener("click", () => {
    document.getElementById("jwtInput").value = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJtY2hlbiIsInJvbGUiOiJhZG1pbiIsImFwaV9rZXkiOiJNUmQtbGVha2VkIn0.";
    runJwtAnalyze();
  });
  document.getElementById("btnJwtClear").addEventListener("click", () => {
    document.getElementById("jwtInput").value = "";
    runJwtAnalyze();
  });

  document.getElementById("btnDecodeRun").addEventListener("click", runDecoder);
  document.getElementById("btnDecodeSample").addEventListener("click", () => {
    document.getElementById("decMode").value = "ps_dec";
    document.getElementById("decInput").value = "aQB3AHIAIABoAHQAdABwADoALwAvADEAMAAuADEAMAAuADIAMAAuADkAOQA6ADgANAA0ADMALwB1AHAAIAAtAE8AdQB0AEYAaQBsAGUAIABDADoAXABVAHMAZQByAHMAXABQAHUAYgBsAGkAYwBcAHUAcABkAGEAdABlAC4AcABzADEA";
    runDecoder();
  });
  document.getElementById("btnDecodeCopy").addEventListener("click", () => {
    if (navigator.clipboard) navigator.clipboard.writeText(document.getElementById("decOutput").textContent);
  });

  document.getElementById("btnIocExtract").addEventListener("click", runIocExtract);
  document.getElementById("btnIocSample").addEventListener("click", () => {
    document.getElementById("iocInput").value = [
      "Received: from unknown ([10.10.20.99]) by mail-gw.meridian.internal",
      "Return-Path: <billing@merid1an-pay.invalid>",
      "Payload: http://10.10.20.99:8443/up",
      "SHA256: 7b4c91e0a3d8f62b51c90e44a72f19d801c3a6e59a01b2c3d4e5f60718293a4b"
    ].join("\n");
    runIocExtract();
  });
  document.getElementById("btnIocCopy").addEventListener("click", () => {
    if (navigator.clipboard) navigator.clipboard.writeText(document.getElementById("iocOutput").textContent);
  });

  const dz = document.getElementById("binDropzone");
  const fi = document.getElementById("binFileInput");
  dz.addEventListener("click", () => fi.click());
  fi.addEventListener("change", () => { if (fi.files[0]) inspectBinaryFile(fi.files[0]); });
  dz.addEventListener("dragover", e => { e.preventDefault(); dz.style.opacity = "0.85"; });
  dz.addEventListener("dragleave", () => { dz.style.opacity = "1"; });
  dz.addEventListener("drop", e => {
    e.preventDefault(); dz.style.opacity = "1";
    if (e.dataTransfer.files[0]) inspectBinaryFile(e.dataTransfer.files[0]);
  });

  document.getElementById("btnEntCalc").addEventListener("click", runEntropyAndHash);
  document.getElementById("btnEntSample").addEventListener("click", () => {
    document.getElementById("entInput").value = "mRd9!xK4qZ8vL2pW7#nB5tY1cF6jH0sG3aE";
    runEntropyAndHash();
  });
  document.getElementById("btnCidrCalc").addEventListener("click", runCidrCalc);
  document.querySelectorAll(".cm-bit").forEach(cb => cb.addEventListener("change", updateChmod));
  runCidrCalc();
  updateChmod();

  document.getElementById("btnLogAnalyze").addEventListener("click", runLogTriage);
  document.getElementById("btnLogSample").addEventListener("click", () => {
    const sample = [];
    for (let i = 0; i < 8; i++) sample.push(`Dec 27 09:14:0${i} web01 sshd[410${i}]: Failed password for invalid user admin from 10.10.20.99 port 5110${i} ssh2`);
    sample.push("Dec 27 09:15:19 web01 sshd[4188]: Accepted password for svc-backup from 10.10.20.99 port 51221 ssh2");
    sample.push("Dec 27 09:16:02 web01 sshd[4190]: Failed password for mchen from 10.10.20.5 port 50211 ssh2");
    document.getElementById("logInput").value = sample.join("\n");
    runLogTriage();
  });

  document.getElementById("btnIamLint").addEventListener("click", runIamLint);
  document.getElementById("btnIamBad").addEventListener("click", () => {
    document.getElementById("iamInput").value = JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Sid: "BackupAccess", Effect: "Allow", Action: ["s3:*", "iam:AttachUserPolicy"], Resource: "*" }]
    }, null, 2);
    runIamLint();
  });
  document.getElementById("btnIamGood").addEventListener("click", () => {
    document.getElementById("iamInput").value = JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        { Sid: "ListPrefix", Effect: "Allow", Action: "s3:ListBucket", Resource: "arn:aws:s3:::meridian-bkp-123456789012", Condition: { StringLike: { "s3:prefix": ["app02", "app02/*"] } } },
        { Sid: "WriteObjects", Effect: "Allow", Action: ["s3:PutObject"], Resource: "arn:aws:s3:::meridian-bkp-123456789012/app02/*" },
        { Sid: "RequireTLS", Effect: "Deny", Action: "s3:*", Resource: ["arn:aws:s3:::meridian-bkp-123456789012", "arn:aws:s3:::meridian-bkp-123456789012/*"], Condition: { Bool: { "aws:SecureTransport": "false" } } }
      ]
    }, null, 2);
    runIamLint();
  });

  renderFlagGrid();
  generateNotes();
  document.getElementById("btnFlagCheck").addEventListener("click", verifyFlag);
  document.getElementById("flagInput").addEventListener("keydown", e => { if (e.key === "Enter") verifyFlag(); });
  document.getElementById("btnFlagReset").addEventListener("click", () => {
    saveSolvedSet(new Set());
    renderFlagGrid();
    document.getElementById("flagFeedback").innerHTML = "";
  });
  document.getElementById("btnNoteGen").addEventListener("click", generateNotes);
  document.getElementById("btnNoteCopy").addEventListener("click", () => {
    if (navigator.clipboard) navigator.clipboard.writeText(document.getElementById("noteOutput").textContent);
  });
  document.getElementById("btnNoteDownload").addEventListener("click", () => {
    const blob = new Blob([document.getElementById("noteOutput").textContent], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "notes.md"; a.click();
    URL.revokeObjectURL(url);
  });
});
