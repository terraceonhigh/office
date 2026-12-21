"""Helpers for the opt-in live smoke tests (tests/test_live_*.py). Not a test module.

- RS256 test keys and JWTs, made with the `openssl` CLI (no new Python dependency). Test-only keys, made fresh in a
  temp dir for every run; nothing here is a real credential.
- A dummy upstream MCP tool server (streamable HTTP, JSON replies, loopback only) that counts its calls and records
  the raw `params` it received, so a test can compare what upstream got with what the gate hashed.
- free_port() and a bounded wait for a TCP listener.
"""
from __future__ import annotations

import base64
import json
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_listening(port: int, timeout_s: float = 20.0, proc=None) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited ({proc.returncode}) before listening on {port}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"nothing listening on 127.0.0.1:{port} after {timeout_s}s")


class RsaKey:
    """An RS256 signing key for test JWTs, via the openssl CLI."""

    def __init__(self, directory: Path, kid: str):
        self.kid = kid
        self.pem = directory / f"{kid}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(self.pem)], check=True, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        out = subprocess.run(["openssl", "rsa", "-in", str(self.pem), "-noout", "-modulus"], check=True,
                             capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL).stdout
        self.n = bytes.fromhex(out.strip().split("=", 1)[1])

    def jwk(self) -> dict:
        return {"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256", "n": b64url(self.n), "e": "AQAB"}

    def sign(self, claims: dict) -> str:
        header = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.pem)], input=signing_input.encode(),
                             check=True, capture_output=True, timeout=30).stdout
        return f"{signing_input}.{b64url(sig)}"


def seat_claims(sub: str, *, subject: str | None = None, ttl_s: int = 3600) -> dict:
    now = int(time.time())
    c = {"iss": "office", "aud": "office-gateway", "sub": sub, "iat": now, "nbf": now - 5, "exp": now + ttl_s}
    if subject is not None:
        c["office_subject"] = subject
    return c


class DummyUpstream:
    """One loopback HTTP server, one MCP endpoint per target at /<target>/mcp. Stateless JSON replies."""

    def __init__(self, tools: dict[str, list[str]]):
        self.tools = tools
        self.calls: list[tuple[str, str, dict]] = []          # (target, tool, arguments)
        self.raw_params: list[tuple[str, bytes]] = []        # (target, the params JSON exactly as received)
        self.methods: list[tuple[str, str]] = []
        self.lock = threading.Lock()
        up = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _target(self):
                parts = self.path.split("?")[0].strip("/").split("/")
                return parts[0] if len(parts) == 2 and parts[1] == "mcp" and parts[0] in up.tools else None

            def do_GET(self):  # noqa: N802 - no server-initiated stream
                self._send(405, b"")

            def do_DELETE(self):  # noqa: N802
                self._send(200, b"")

            def do_POST(self):  # noqa: N802
                target = self._target()
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if target is None:
                    return self._send(404, b"")
                msg = json.loads(body)
                if not isinstance(msg, dict) or "id" not in msg:
                    return self._send(202, b"")
                reply = up.handle(target, msg, body)
                self._send(200, json.dumps(reply).encode(), {"Mcp-Session-Id": f"up-{target}"})

            def _send(self, status, data, headers=None):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def url(self, target: str) -> str:
        return f"http://127.0.0.1:{self.port}/{target}/mcp"

    def handle(self, target: str, msg: dict, body: bytes) -> dict:
        mid, method, params = msg["id"], msg.get("method"), msg.get("params") or {}
        with self.lock:
            self.methods.append((target, method))
        ok = lambda result: {"jsonrpc": "2.0", "id": mid, "result": result}  # noqa: E731
        if method == "initialize":
            return ok({"protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                       "serverInfo": {"name": f"dummy-{target}", "version": "0"}})
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": [{"name": n, "description": f"{target} {n}",
                                  "inputSchema": {"type": "object", "additionalProperties": True}}
                                 for n in self.tools[target]]})
        if method == "tools/call":
            name = params.get("name")
            if name not in self.tools[target]:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
            raw = json.dumps(json.loads(body)["params"]).encode()
            with self.lock:
                self.calls.append((target, name, params.get("arguments")))
                self.raw_params.append((target, raw))
            return ok({"content": [{"type": "text", "text": f"upstream {target}.{name} ran"}], "isError": False})
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}

    def count(self, target: str, tool: str) -> int:
        with self.lock:
            return sum(1 for t, n, _ in self.calls if (t, n) == (target, tool))

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
