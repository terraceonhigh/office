"""The webhook receiver: stdlib ThreadingHTTPServer. `python -m tickets --config FILE [check]`.

Per request, in this order, and nothing is parsed before the signature checks out:
  1. POST to /hook/<shape> only (jira, github, linear, generic); else 404/405;
  2. a Content-Length of ASCII digits no larger than max_body_bytes (else 411/413, the body is never read); any
     Transfer-Encoding is refused (411); the socket times out after request_timeout_s (a slow client is dropped);
  3. HMAC-SHA256 of the raw body with the shared secret, compared in constant time; the signature comes from
     X-Office-Signature, X-Hub-Signature-256, X-Hub-Signature (sha256= form only) or Linear-Signature, as
     `sha256=<hex>` or bare hex. Missing or wrong: 401 with no detail;
  4. strict JSON and the shape's parser (400 on anything unexpected; nothing runs);
  5. the dispatcher (tickets.dispatch). A broken state file is 503: fail closed.
At most MAX_INFLIGHT requests are handled at once (503 beyond), and at most MAX_CONNECTIONS are open (closed beyond);
request line, headers and body together must arrive within request_timeout_s. Logs carry method, path, status and ms only.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tickets.config import ConfigError, load, read_secret
from tickets.dispatch import Dispatcher
from tickets.parse import SHAPES, BadPayload, parse
from tickets.state import Store, StoreError

SIG_HEADERS = ("X-Office-Signature", "X-Hub-Signature-256", "X-Hub-Signature", "Linear-Signature")
DELIVERY_HEADERS = ("X-Office-Delivery", "X-GitHub-Delivery", "X-Atlassian-Webhook-Identifier", "Linear-Delivery")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
DIGITS = re.compile(r"^[0-9]{1,12}$")
MAX_INFLIGHT = 32
MAX_CONNECTIONS = 128


class Server(ThreadingHTTPServer):
    """At most MAX_CONNECTIONS open at once; beyond that a new connection is closed before a thread is spent."""
    daemon_threads = True

    def __init__(self, *a, **kw):
        self._conns = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*a, **kw)

    def process_request(self, request, client_address):
        if not self._conns.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conns.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conns.release()


def signature_ok(secret: bytes, body: bytes, headers) -> bool:
    given = None
    for h in SIG_HEADERS:
        v = headers.get(h)
        if v is None:
            continue
        v = v.strip()
        if v.lower().startswith("sha256="):
            v = v[7:]
        elif h == "X-Hub-Signature":                 # GitHub's legacy header is SHA-1 without the prefix
            continue
        given = v
        break
    if given is None or not HEX64.match(given):
        return False
    want = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), given.lower().encode())


def make_handler(dispatcher: Dispatcher, secret: bytes, max_body: int, timeout_s: float):
    slots = threading.BoundedSemaphore(MAX_INFLIGHT)

    class Handler(BaseHTTPRequestHandler):
        timeout = timeout_s                          # StreamRequestHandler sets it on the socket
        server_version = "office-tickets"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):           # no bodies, no headers, no query strings
            pass

        def setup(self):
            super().setup()
            # A hard deadline on the request line, headers and body together: a per-read socket timeout alone lets a
            # client trickle one header byte at a time. Cancelled once the body is in (do_POST) or in finish().
            self._deadline = threading.Timer(timeout_s, self._cut)
            self._deadline.daemon = True
            self._deadline.start()

        def _cut(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            self._deadline.cancel()
            try:
                super().finish()
            except OSError:
                pass

        def _reply(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=True).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
            t = getattr(self, "_t0", None)
            print(f"tickets {self.command} {self.path.split('?')[0][:40]} {code} "
                  f"{int((time.monotonic() - t) * 1000) if t else 0}ms", file=sys.stderr, flush=True)

        def _read_body(self, size: int) -> bytes | None:
            """The whole body within timeout_s in total (a per-read socket timeout alone lets a client trickle)."""
            deadline = self._t0 + timeout_s
            parts, got = [], 0
            try:
                while got < size:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        return None
                    self.connection.settimeout(left)
                    chunk = self.rfile.read1(min(64 << 10, size - got))
                    if not chunk:
                        break
                    parts.append(chunk)
                    got += len(chunk)
            except OSError:
                return None
            return b"".join(parts)

        def do_GET(self):
            self._reply(405, {"error": "method not allowed"})

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET

        def do_POST(self):
            self._t0 = time.monotonic()
            path = self.path.split("?", 1)[0]
            shape = path[len("/hook/"):] if path.startswith("/hook/") else ""
            if shape not in SHAPES:
                return self._reply(404, {"error": "not found"})
            if self.headers.get("Transfer-Encoding") is not None:
                return self._reply(411, {"error": "Content-Length required"})
            n = self.headers.get_all("Content-Length") or []
            if len(n) != 1 or not DIGITS.match(n[0].strip()):
                return self._reply(411, {"error": "Content-Length required"})
            size = int(n[0])
            if size > max_body:
                return self._reply(413, {"error": "body too large"})
            if not slots.acquire(blocking=False):
                return self._reply(503, {"error": "busy"})
            try:
                body = self._read_body(size)
                if body is None:                      # too slow, or the socket failed: drop the client
                    self.close_connection = True
                    return
                self._deadline.cancel()               # the reply may take the state lock's time (bounded, 10 s)
                if len(body) != size:
                    return self._reply(400, {"error": "short body"})
                if not signature_ok(secret, body, self.headers):
                    return self._reply(401, {"error": "unauthorized"})
                delivery = next((self.headers.get(h) for h in DELIVERY_HEADERS if self.headers.get(h)), None)
                try:
                    ev = parse(shape, body, delivery)
                except BadPayload:
                    return self._reply(400, {"error": "bad payload"})
                if ev is None:
                    return self._reply(200, {"status": "ignored", "reason": "not a label event"})
                try:
                    out = dispatcher.handle(ev)
                except (StoreError, OSError):
                    return self._reply(503, {"error": "state unavailable"})
                return self._reply(202 if out.get("status", "").startswith("queued") else 200, out)
            finally:
                slots.release()

    return Handler


def build(cfg_path: str, **dispatcher_kw):
    cfg = load(cfg_path)
    secret = read_secret(cfg.secret_file)
    store = Store(cfg.state_dir)
    disp = Dispatcher(cfg, store, **dispatcher_kw)
    httpd = Server(cfg.listen, make_handler(disp, secret, cfg.max_body_bytes, cfg.request_timeout_s))
    return cfg, disp, httpd


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="office-tickets", description="Route labelled tickets to seats by attribute.")
    ap.add_argument("cmd", nargs="?", choices=("serve", "check"), default="serve")
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            cfg = load(a.config)
            read_secret(cfg.secret_file)
            print(json.dumps({"status": "ok", "seats": [s.name for s in cfg.seats]}))
            return 0
        cfg, disp, httpd = build(a.config)
    except (ConfigError, StoreError, OSError) as e:
        print(json.dumps({"status": "config", "detail": str(e)}))
        return 2
    disp.recover()
    print(f"tickets listening on {cfg.listen[0]}:{cfg.listen[1]}", file=sys.stderr, flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
