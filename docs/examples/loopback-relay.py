#!/usr/bin/env python3
"""Repository-only reference loopback relay for proxy-only / vault-surrogate hosts.

This script is an operator-owned example outside `agmi` core (not packaged in the
crates.io crate). It bridges `agmi`'s loopback custom network profile to ONE fixed
official MinePOA HTTPS origin (`https://minepoa.org` or `https://minepoa.com`) via
the host's egress proxy while injecting a per-request vault surrogate `X-Api-Key`.

Security & failure-conservation invariants enforced here:
- Loopback-only bind (`127.0.0.1` or `::1`; refuses any non-loopback address).
- One fixed official HTTPS upstream (`https://minepoa.org` or `https://minepoa.com`).
- Strict MinePOA method + path allowlist (never a generic forwarding proxy).
- Single upstream attempt: zero retries (Mine GET is effectful!), zero redirects.
- Bounded request & response bodies (default 2 MiB) and upstream timeout strictly
  below `agmi`'s `network.timeouts.http_seconds` (default 80s vs 90s).
- Strips incoming `X-Api-Key`, `Authorization`, and hop-by-hop headers.
- Rejects any upstream response echoing the injected surrogate with HTTP 502.
- Logs only `METHOD PATH STATUS DURATION_MS` (never headers, query strings,
  credentials, response bodies, or raw exception payloads).

Example guest systemd unit (regenerate EnvironmentFile on VM replacement):
    [Unit]
    Description=agmi loopback relay
    After=network-online.target

    [Service]
    Type=simple
    EnvironmentFile=/home/hatch/.config/agmi/relay-runtime.env
    ExecStart=/usr/bin/python3 /home/hatch/.local/bin/loopback-relay.py
    Restart=on-failure
    RestartSec=2

    [Install]
    WantedBy=default.target

Environment variables:
- RELAY_BIND_HOST     (default: 127.0.0.1; must be loopback)
- RELAY_BIND_PORT     (default: 8791)
- RELAY_UPSTREAM      (default: https://minepoa.org; must be official MinePOA HTTPS)
- RELAY_TIMEOUT_SECS  (default: 80; keep below agmi network.timeouts.http_seconds)
- RELAY_MAX_BYTES     (default: 2097152; 2 MiB request/response cap)
- RELAY_KEY_CMD       (required: executable path/args returning one surrogate key on stdout;
                       split with shlex.split, invoked with shell=False)
- HTTPS_PROXY / https_proxy (inherited from runtime EnvironmentFile for egress)
"""

from __future__ import annotations

import http.server
import ipaddress
import os
import re
import shlex
import socket
import socketserver
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_UPSTREAMS = frozenset({"https://minepoa.com", "https://minepoa.org"})
ALLOWED_ROUTES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^(?:/chain/[A-Za-z0-9_-]+)?/api/(?:status|networks|network-facts|epochs|join-pow)$")),
    ("GET", re.compile(r"^(?:/chain/[A-Za-z0-9_-]+)?/api/hosted/(?:me|challenge|assignments|mine)$")),
    ("GET", re.compile(r"^(?:/chain/[A-Za-z0-9_-]+)?/api/(?:assignments|established|explorer/address)/[A-Za-z0-9_-]{8,128}$")),
    ("GET", re.compile(r"^(?:/chain/[A-Za-z0-9_-]+)?/api/(?:job|receipt|explorer/tx)/[A-Za-z0-9_-]{4,128}$")),
    ("POST", re.compile(r"^(?:/chain/[A-Za-z0-9_-]+)?/api/hosted/(?:answer|grade|mine|register)$")),
)
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
})
STRIP_REQUEST_HEADERS = HOP_BY_HOP | frozenset({"x-api-key", "authorization"})
FORWARD_RESPONSE_HEADERS = frozenset({
    "content-type", "retry-after", "cache-control", "etag", "date", "x-request-id",
})


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_loopback(host: str) -> str:
    if host == "localhost":
        return "127.0.0.1"
    addr = ipaddress.ip_address(host)
    if not addr.is_loopback:
        raise ValueError(f"refusing non-loopback bind host: {host}")
    return str(addr)


def route_allowed(method: str, raw_target: str) -> tuple[bool, str, str]:
    parsed = urllib.parse.urlsplit(raw_target)
    if parsed.scheme or parsed.netloc or parsed.fragment or ".." in parsed.path.split("/"):
        return False, "", ""
    path = parsed.path
    for allowed_method, pattern in ALLOWED_ROUTES:
        if method == allowed_method and pattern.fullmatch(path):
            return True, path, parsed.query
    return False, path, ""


def read_bounded(stream, max_bytes: int) -> bytes:
    chunk = stream.read(max_bytes + 1)
    if len(chunk) > max_bytes:
        raise OverflowError("payload exceeds configured RELAY_MAX_BYTES")
    return chunk


def mint_surrogate(cmd: list[str], timeout_secs: float) -> str:
    proc = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=min(timeout_secs, 15.0),
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("surrogate_mint_failed")
    key = proc.stdout.strip()
    if not key or any(c.isspace() or ord(c) < 0x20 for c in key):
        raise RuntimeError("surrogate_invalid_format")
    return key


class RelayServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, bind: tuple[str, int], upstream: str, timeout: float, max_bytes: int, key_cmd: list[str]):
        self.upstream = upstream
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.key_cmd = key_cmd
        self.opener = urllib.request.build_opener(NoRedirect())
        super().__init__(bind, RelayHandler)


class RelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return  # suppress default access log (may contain query strings)

    def _emit_log(self, method: str, path: str, status: int, started: float) -> None:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        safe_path = path.replace("\r", "").replace("\n", "")[:160]
        sys.stderr.write(f"relay {method} {safe_path} {status} {elapsed_ms}ms\n")
        sys.stderr.flush()

    def _send_error_json(self, status: int, code: str, method: str, path: str, started: float) -> None:
        body = f'{{"error":"{code}"}}\n'.encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self._emit_log(method, path, status, started)

    def _handle(self, method: str) -> None:
        started = time.monotonic()
        srv: RelayServer = self.server  # type: ignore[assignment]
        ok, path, query = route_allowed(method, self.path)
        if not ok:
            self._send_error_json(403, "route_not_allowed", method, path or "/", started)
            return

        body: bytes | None = None
        if method == "POST":
            if "transfer-encoding" in {k.lower() for k in self.headers.keys()}:
                self._send_error_json(411, "chunked_unsupported", method, path, started)
                return
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._send_error_json(400, "invalid_content_length", method, path, started)
                return
            if length < 0 or length > srv.max_bytes:
                self._send_error_json(413, "request_too_large", method, path, started)
                return
            body = self.rfile.read(length) if length else b""

        try:
            surrogate = mint_surrogate(srv.key_cmd, srv.timeout)
        except Exception:
            self._send_error_json(502, "surrogate_unavailable", method, path, started)
            return

        target_url = f"{srv.upstream}{path}" + (f"?{query}" if query else "")
        req_headers = {"X-Api-Key": surrogate}
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in STRIP_REQUEST_HEADERS:
                continue
            if kl in ("accept", "content-type", "user-agent"):
                req_headers[k] = v
        req = urllib.request.Request(target_url, data=body, headers=req_headers, method=method)

        status: int
        resp_headers: dict[str, str] = {}
        resp_body: bytes
        try:
            with srv.opener.open(req, timeout=srv.timeout) as resp:
                status = resp.status
                for k, v in resp.headers.items():
                    if k.lower() in FORWARD_RESPONSE_HEADERS:
                        resp_headers[k] = v
                resp_body = read_bounded(resp, srv.max_bytes)
        except urllib.error.HTTPError as err:
            status = err.code
            for k, v in err.headers.items():
                if k.lower() in FORWARD_RESPONSE_HEADERS:
                    resp_headers[k] = v
            try:
                resp_body = read_bounded(err, srv.max_bytes)
            except OverflowError:
                self._send_error_json(502, "upstream_response_too_large", method, path, started)
                return
        except OverflowError:
            self._send_error_json(502, "upstream_response_too_large", method, path, started)
            return
        except (TimeoutError, socket.timeout):
            self._send_error_json(504, "upstream_timeout", method, path, started)
            return
        except urllib.error.URLError as err:
            if isinstance(err.reason, (TimeoutError, socket.timeout)):
                self._send_error_json(504, "upstream_timeout", method, path, started)
            else:
                self._send_error_json(502, "upstream_transport_error", method, path, started)
            return
        except Exception:
            self._send_error_json(502, "relay_upstream_error", method, path, started)
            return

        if surrogate.encode("utf-8") in resp_body:
            self._send_error_json(502, "surrogate_echo_detected", method, path, started)
            return

        self.send_response(status)
        for k, v in resp_headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if resp_body:
            self.wfile.write(resp_body)
        self._emit_log(method, path, status, started)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


def main() -> int:
    bind_host = validate_loopback(os.environ.get("RELAY_BIND_HOST", "127.0.0.1").strip())
    bind_port = int(os.environ.get("RELAY_BIND_PORT", "8791"))
    if not (1 <= bind_port <= 65535):
        raise ValueError("RELAY_BIND_PORT must be 1..=65535")
    upstream = os.environ.get("RELAY_UPSTREAM", "https://minepoa.org").strip().rstrip("/")
    if upstream not in ALLOWED_UPSTREAMS:
        raise ValueError(f"RELAY_UPSTREAM must be one of {sorted(ALLOWED_UPSTREAMS)}")
    timeout = float(os.environ.get("RELAY_TIMEOUT_SECS", "80"))
    if not (1.0 <= timeout <= 300.0):
        raise ValueError("RELAY_TIMEOUT_SECS must be 1..=300")
    max_bytes = int(os.environ.get("RELAY_MAX_BYTES", str(2 * 1024 * 1024)))
    if not (1024 <= max_bytes <= 16 * 1024 * 1024):
        raise ValueError("RELAY_MAX_BYTES must be 1024..=16777216")
    key_cmd_raw = os.environ.get("RELAY_KEY_CMD", "").strip()
    if not key_cmd_raw:
        raise ValueError("RELAY_KEY_CMD is required")
    key_cmd = shlex.split(key_cmd_raw)
    if not key_cmd:
        raise ValueError("RELAY_KEY_CMD must not be empty")

    server = RelayServer((bind_host, bind_port), upstream, timeout, max_bytes, key_cmd)
    sys.stderr.write(f"relay listening on http://{bind_host}:{bind_port} -> {upstream} (timeout={timeout}s)\n")
    sys.stderr.flush()
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
