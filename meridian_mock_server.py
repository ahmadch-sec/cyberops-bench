#!/usr/bin/env python3
"""
meridian_mock_server.py — Localhouse-Only Mock Target Services (Chapters 4 & 5)
Companion to: The Practical Python for Cybersecurity Playbook (by Ahmad Husnain)

Binds STRICTLY to 127.0.0.1 on unprivileged ports (zero root/admin privileges needed):
  - 127.0.0.1:18022  Mock OpenSSH greeting banner
  - 127.0.0.1:18080  Mock web01 staging HTTP server (Soft-404, /config.json.bak, /robots.txt, /api/v1/login)
  - 127.0.0.1:18090  Mock MERIDIAN-DIAG v2.0 banner (Chapter 4 CTF flag)

Press Ctrl+C to stop cleanly.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
SOFT404_BODY = (
    "<!DOCTYPE html><html><head><title>Meridian Portal</title></head>"
    "<body><h1>Notice</h1><p>The requested resource could not be located on "
    "web01.meridian.internal staging node. Reference ID: MRD-SOFT-404-FIXED-LEN."
    "</p></body></html>"
).encode("utf-8")


def _make_jwt(sub: str, role: str, uid: int) -> str:
    def b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps({"sub": sub, "role": role, "uid": uid}, separators=(",", ":")).encode())
    s = b64u(hmac.new(b"meridian-staging-demo-secret", f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{s}"


def _banner_listener(port: int, banner: bytes, stop_evt: threading.Event) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, port))
    srv.listen(16)
    srv.settimeout(0.5)
    try:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                conn.sendall(banner)
    finally:
        srv.close()


class MeridianStagingHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = "(Ubuntu)"

    def log_message(self, fmt: str, *args) -> None:
        return  # Keep lab terminal clean

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Meridian-Env", "staging")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if self.path == "/":
            html = (
                b"<html><body><h1>Meridian Staging Portal</h1>"
                b"<!-- TODO(dpatel): remove /config.json.bak before prod --></body></html>"
            )
            self._send(200, html, extra={"Set-Cookie": "portal_env=staging; Path=/"})
        elif self.path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /staff-portal/\nDisallow: /backup/\n", "text/plain")
        elif self.path == "/staff-portal/":
            self._send(302, b"", extra={"Location": "/staff-portal/login"})
        elif self.path == "/backup":
            self._send(403, b"403 Forbidden\n", "text/plain")
        elif self.path == "/config.json.bak":
            cfg = {
                "env": "staging",
                "api_base": "/api/v1",
                "endpoints": ["/api/v1/login", "/api/v1/status"],
                "ctf_flag": "FLAG{soft404_calibrated_staging_cfg_leak}",
            }
            self._send(200, json.dumps(cfg, indent=2).encode("utf-8"), "application/json")
        elif self.path == "/api/v1/status":
            self._send(200, b'{"status":"ok","node":"web01.meridian.internal"}', "application/json")
        else:
            # Intentional Soft-404 (200 OK with fixed-length notice) to test Chapter 5 calibration!
            self._send(200, SOFT404_BODY)

    def do_POST(self) -> None:
        if self.path == "/api/v1/login":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send(400, b'{"error":"bad json"}', "application/json")
                return
            if data.get("user") == "mchen" and data.get("pass") == "Meridian#2026":
                tok = _make_jwt("mchen", "viewer", 1002)
                self._send(200, json.dumps({"token": tok}).encode("utf-8"), "application/json")
            else:
                self._send(401, b'{"error":"invalid credentials"}', "application/json")
        else:
            self._send(405, b'{"error":"method not allowed"}', "application/json")


def start_background_servers() -> tuple[threading.Event, ThreadingHTTPServer, list[threading.Thread]]:
    stop_evt = threading.Event()
    t1 = threading.Thread(
        target=_banner_listener,
        args=(18022, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", stop_evt),
        daemon=True,
    )
    t2 = threading.Thread(
        target=_banner_listener,
        args=(18090, b"MERIDIAN-DIAG v2.0 | Status: OK | FLAG{async_banner_port_18090_diag_v2}\r\n", stop_evt),
        daemon=True,
    )
    httpd = ThreadingHTTPServer((HOST, 18080), MeridianStagingHandler)
    t3 = threading.Thread(target=httpd.serve_forever, daemon=True)
    for t in (t1, t2, t3):
        t.start()
    return stop_evt, httpd, [t1, t2, t3]


if __name__ == "__main__":
    stop_evt, httpd, threads = start_background_servers()
    print(f"[+] Meridian Local Mock Services running on {HOST}:")
    print("    - 127.0.0.1:18022  (Mock OpenSSH Banner)")
    print("    - 127.0.0.1:18080  (Mock Staging HTTP / Soft-404 / JWT API)")
    print("    - 127.0.0.1:18090  (Mock MERIDIAN-DIAG v2.0 Banner)")
    print("[*] Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n[*] Shutting down mock services...")
        stop_evt.set()
        httpd.shutdown()
        httpd.server_close()
