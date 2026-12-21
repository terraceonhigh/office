"""keyproxy: a tiny key-injecting reverse proxy (one instance and one config per seat). Stdlib only.

The seat's harness points a plain-HTTP baseURL at a route on this proxy, e.g.
`http://127.0.0.1:9081/openrouter/v1`. A CONNECT proxy can't inject a header into TLS, so this one terminates
plain HTTP from the seat and opens its own HTTPS connection upstream. For each request it:
- matches the first path segment exactly against the seat's route table and refuses anything else (404);
- refuses traversal or ambiguous paths (`..`, `.`, `//`, `\\`, NUL, encoded `.` `/` `\\`): 400;
- rebuilds the headers: drops every seat-sent credential header (Authorization, Proxy-Authorization, x-api-key,
  api-key, the route's own key header), Host, Content-Length and hop-by-hop headers, then adds the route's key read
  from a file only the proxy can read;
- forwards the body (Content-Length only, capped) and streams the answer back chunk by chunk (SSE passthrough).

It never logs keys, headers, paths, queries or bodies: one line per request (method, route, status, ms), and only
the exception class name on errors. Policy (which routes, which upstreams, which keys) is config; the code enforces
the invariants: https upstreams, owner-only key files, token-only keys, exact route match. Any doubt is a refusal.

Run: `python -m keyproxy.server --config /etc/office/keyproxy/<seat>.toml`. Config (TOML):

    seat = "researcher"                       # for the log line only
    listen = "127.0.0.1:9081"
    # upstream_proxy = "http://office-egress:8888"   # optional CONNECT proxy for the upstream HTTPS leg
    # timeout_s = 600                         # upstream idle timeout (per read), default 600
    # max_body_bytes = 33554432               # request body cap, default 32 MiB

    [routes.openrouter]
    upstream = "https://openrouter.ai/api"    # /openrouter/v1/... -> https://openrouter.ai/api/v1/...
    key_file = "/run/keyproxy/openrouter.key" # mode 0600 or stricter, owned by the proxy user
    # header = "Authorization"                # default; e.g. "x-api-key" with scheme = "" for Anthropic
    # scheme = "Bearer"                       # default; the value sent is "<scheme> <key>" or just "<key>"
"""
from __future__ import annotations

import argparse
import http.client
import logging
import os
import re
import socket
import ssl
import stat
import sys
import time
import tomllib
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("keyproxy")

ROUTE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
KEY_RE = re.compile(r"^[A-Za-z0-9._~+/=:-]{1,4096}$")          # a bearer-style token; no spaces, CR, LF, NUL
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")  # RFC 9110 token
SCHEME_RE = re.compile(r"^[A-Za-z0-9._-]{0,32}$")
BAD_VALUE_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")             # control chars except HTAB
# Raw-path refusals: encoded dot, slash, backslash or NUL (any case) and any backslash or control char.
BAD_RAW_RE = re.compile(r"%(2e|2f|5c|00)|\\|[\x00-\x20\x7f]", re.I)
DIGITS_RE = re.compile(r"[0-9]{1,18}")                                 # ASCII only: str.isdigit() takes '²'

CREDENTIAL_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "api-key", "cookie"}
HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
              "host", "content-length", "expect"}
RESP_DROP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
             "content-length", "set-cookie"}
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Route:
    name: str
    scheme: str           # "https" (or "http" only with insecure_loopback_upstream, tests)
    host: str
    port: int
    base_path: str        # "" or "/api" (no trailing slash)
    key_file: str
    header: str
    auth_scheme: str


@dataclass(frozen=True)
class Config:
    seat: str
    listen_host: str
    listen_port: int
    routes: dict
    upstream_proxy: tuple | None
    timeout_s: float
    max_body_bytes: int


def _hostport(s: str, what: str) -> tuple[str, int]:
    u = urllib.parse.urlsplit("//" + s)
    if not u.hostname or not u.port or u.path or u.query or u.username:
        raise ConfigError(f"{what} must be host:port")
    return u.hostname, u.port


def load_config(data: dict, *, insecure_loopback_upstream: bool = False) -> Config:
    try:
        return _load_config(data, insecure_loopback_upstream)
    except ConfigError:
        raise
    except (ValueError, TypeError) as e:      # e.g. urllib's 'Port out of range': still a refusal, not a crash
        raise ConfigError(f"bad config value ({type(e).__name__})") from None


def _load_config(data: dict, insecure_loopback_upstream: bool) -> Config:
    """Validate a parsed config dict. Raises ConfigError on anything doubtful (fail closed).

    insecure_loopback_upstream lets tests use a plain-HTTP fake upstream on loopback. It is a constructor
    argument only: no config key or CLI flag turns it on."""
    if not isinstance(data, dict):
        raise ConfigError("config must be a table")
    unknown = set(data) - {"seat", "listen", "routes", "upstream_proxy", "timeout_s", "max_body_bytes"}
    if unknown:
        raise ConfigError(f"unknown config keys: {sorted(unknown)}")
    seat = data.get("seat", "")
    if not isinstance(seat, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{0,64}", seat):
        raise ConfigError("seat must be a short name")
    lh, lp = _hostport(str(data.get("listen", "127.0.0.1:9081")), "listen")
    proxy = None
    if data.get("upstream_proxy"):
        pu = urllib.parse.urlsplit(str(data["upstream_proxy"]))
        if pu.scheme != "http" or not pu.hostname or not pu.port or pu.path not in ("", "/") or pu.username:
            raise ConfigError("upstream_proxy must be http://host:port")
        proxy = (pu.hostname, pu.port)
    timeout_s = data.get("timeout_s", 600)
    max_body = data.get("max_body_bytes", 32 * 1024 * 1024)
    if not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool) or not 1 <= timeout_s <= 86400:
        raise ConfigError("timeout_s must be 1..86400")
    if not isinstance(max_body, int) or isinstance(max_body, bool) or not 0 <= max_body <= 1 << 30:
        raise ConfigError("max_body_bytes must be 0..1 GiB")
    raw_routes = data.get("routes")
    if not isinstance(raw_routes, dict) or not raw_routes:
        raise ConfigError("routes must be a non-empty table")
    routes = {}
    for name, r in raw_routes.items():
        if not isinstance(name, str) or not ROUTE_RE.match(name):
            raise ConfigError(f"bad route name {name!r}: must match {ROUTE_RE.pattern}")
        if not isinstance(r, dict) or set(r) - {"upstream", "key_file", "header", "scheme"}:
            raise ConfigError(f"route {name}: only upstream, key_file, header, scheme are allowed")
        u = urllib.parse.urlsplit(str(r.get("upstream", "")))
        loop_ok = insecure_loopback_upstream and u.scheme == "http" and u.hostname in LOOPBACK
        if not (u.scheme == "https" or loop_ok) or not u.hostname:
            raise ConfigError(f"route {name}: upstream must be an https:// URL")
        if u.query or u.fragment or u.username or u.password or "%" in u.path or "\\" in u.path:
            raise ConfigError(f"route {name}: upstream must be scheme://host[:port][/path] only")
        segs = [s for s in u.path.split("/") if s]
        if any(s in (".", "..") for s in segs) or "//" in u.path:
            raise ConfigError(f"route {name}: upstream path must be normalised")
        key_file = r.get("key_file")
        if not isinstance(key_file, str) or not os.path.isabs(key_file):
            raise ConfigError(f"route {name}: key_file must be an absolute path")
        header = r.get("header", "Authorization")
        auth_scheme = r.get("scheme", "Bearer" if str(header).lower() == "authorization" else "")
        if not isinstance(header, str) or not HEADER_NAME_RE.match(header) or header.lower() in HOP_BY_HOP:
            raise ConfigError(f"route {name}: bad header name")
        if not isinstance(auth_scheme, str) or not SCHEME_RE.match(auth_scheme):
            raise ConfigError(f"route {name}: bad scheme")
        route = Route(name=name, scheme=u.scheme, host=u.hostname,
                      port=u.port or (443 if u.scheme == "https" else 80),
                      base_path="/" + "/".join(segs) if segs else "", key_file=key_file, header=header,
                      auth_scheme=auth_scheme)
        read_key(route)          # refuse to start on a missing, loose or malformed key file
        routes[name] = route
    return Config(seat=seat, listen_host=lh, listen_port=lp, routes=routes, upstream_proxy=proxy,
                  timeout_s=float(timeout_s), max_body_bytes=max_body)


def read_key(route: Route) -> str:
    """Read the route's key, re-checked on every request (rotation needs no restart). Raises ConfigError, whose
    message never contains the key."""
    try:
        fd = os.open(route.key_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)   # NONBLOCK: a FIFO must not hang us
    except OSError as e:
        raise ConfigError(f"route {route.name}: key file unreadable ({type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"route {route.name}: key file is not a regular file")
        if st.st_mode & 0o077:
            raise ConfigError(f"route {route.name}: key file must be owner-only (chmod 600)")
        if st.st_uid != os.geteuid():
            raise ConfigError(f"route {route.name}: key file must be owned by the proxy user")
        raw = os.read(fd, 8192)
    finally:
        os.close(fd)
    try:
        key = raw.decode("ascii").rstrip("\r\n")
    except UnicodeDecodeError:
        raise ConfigError(f"route {route.name}: key file is not ASCII") from None
    if not KEY_RE.match(key):
        raise ConfigError(f"route {route.name}: key file must hold one token on one line")
    return key


def split_target(target: str, routes: dict):
    """Map a request target to (route, upstream path+query). Returns (None, status) on refusal."""
    if not target.startswith("/") or target.startswith("//"):
        return None, 400                    # absolute-form, authority-form, '*', or '//host'
    path, sep, query = target.partition("?")
    if BAD_RAW_RE.search(path) or "#" in target:
        return None, 400
    name, _, rest = path[1:].partition("/")
    route = routes.get(name)
    if route is None:
        return None, 404
    decoded = urllib.parse.unquote(rest)
    if BAD_RAW_RE.search(decoded) or "//" in decoded:
        return None, 400
    if any(s.split(";")[0] in (".", "..") for s in decoded.split("/")):     # '..;' is '..' to some servers
        return None, 400
    if BAD_VALUE_RE.search(query) or " " in query:
        return None, 400
    up = route.base_path + "/" + rest
    return route, up + (sep + query if sep else "")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "office-keyproxy"
    sys_version = ""
    timeout = 120                        # client socket: reading the request, writing the answer
    cfg: Config                          # set on the subclass by make_server

    # -- logging: never the path, query, headers or body ---------------------------------------------
    def log_message(self, format, *args):     # noqa: A002 - BaseHTTPRequestHandler's signature
        pass

    def log_error(self, format, *args):       # noqa: A002 - default would echo the raw request line
        log.warning("keyproxy seat=%s bad request from client", self.cfg.seat)

    def _done(self, route: str, status: int, t0: float, err: str = "") -> None:
        log.info("keyproxy seat=%s method=%s route=%s status=%s ms=%d%s", self.cfg.seat,
                 self.command if self.command in METHODS else "?", route, status,
                 (time.monotonic() - t0) * 1000, f" error={err}" if err else "")

    def _refuse(self, status: int, route: str, t0: float, err: str = "") -> None:
        body = (http.client.responses.get(status, "error") + "\n").encode()
        try:
            self.send_response_only(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True
        self._done(route, status, t0, err)

    # -- the one request path ------------------------------------------------------------------------
    def _proxy(self) -> None:
        t0 = time.monotonic()
        self.close_connection = True
        # The raw target from the request line: http.server rewrites a leading '//' in self.path.
        parts = self.requestline.split(" ")
        target = parts[1] if len(parts) == 3 else ""
        route, up_target = split_target(target, self.cfg.routes)
        if route is None:
            return self._refuse(up_target, "-", t0)
        rn = route.name
        if self.headers.get_all("Transfer-Encoding"):     # any of them, not just the first: no TE+CL ambiguity
            return self._refuse(411, rn, t0)

        out = []
        drop = set(HOP_BY_HOP) | CREDENTIAL_HEADERS | {route.header.lower()}
        drop |= {t.strip().lower() for t in self.headers.get("Connection", "").split(",") if t.strip()}
        for k, v in self.headers.items():
            if BAD_VALUE_RE.search(k) or BAD_VALUE_RE.search(v) or not HEADER_NAME_RE.match(k):
                return self._refuse(400, rn, t0)
            if k.lower() not in drop:
                out.append((k, v))

        cl = self.headers.get_all("Content-Length") or []
        if len(cl) > 1 or (cl and not DIGITS_RE.fullmatch(cl[0].strip())):
            return self._refuse(400, rn, t0)
        length = int(cl[0]) if cl else 0
        if length > self.cfg.max_body_bytes:
            return self._refuse(413, rn, t0)

        try:
            key = read_key(route)
        except ConfigError:
            return self._refuse(503, rn, t0, "key")

        try:
            body = self.rfile.read(length) if length else b""
            if len(body) != length:
                return self._refuse(400, rn, t0)
        except (OSError, ValueError) as e:
            return self._refuse(400, rn, t0, type(e).__name__)

        conn = None
        try:
            conn = self._connect(route)
            conn.putrequest(self.command, up_target, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", route.host if route.port in (80, 443) else f"{route.host}:{route.port}")
            for k, v in out:
                conn.putheader(k, v)
            conn.putheader(route.header, f"{route.auth_scheme} {key}" if route.auth_scheme else key)
            if body or self.command in ("POST", "PUT", "PATCH"):
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body or None)
            del key
            resp = conn.getresponse()
        except Exception as e:  # noqa: BLE001 - class name only: http.client errors can echo header values
            if conn is not None:
                conn.close()
            return self._refuse(502, rn, t0, type(e).__name__)

        status = resp.status
        try:
            self.send_response_only(status, resp.reason if not BAD_VALUE_RE.search(resp.reason or "") else None)
            for k, v in resp.getheaders():
                if k.lower() in RESP_DROP or BAD_VALUE_RE.search(k) or BAD_VALUE_RE.search(v):
                    continue
                self.send_header(k, v)
            clen = resp.getheader("Content-Length")
            no_body = self.command == "HEAD" or status in (204, 304) or 100 <= status < 200
            if clen is not None and DIGITS_RE.fullmatch(clen.strip()) and resp.chunked is False:
                self.send_header("Content-Length", clen.strip())
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            if not no_body:
                while True:
                    chunk = resp.read1(65536)     # what has arrived, not a full 64 KiB: SSE events pass at once
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            self._done(rn, status, t0)
        except Exception as e:  # noqa: BLE001 - client went away or upstream broke mid-stream
            self._done(rn, status, t0, type(e).__name__)
        finally:
            conn.close()

    def _connect(self, route: Route) -> http.client.HTTPConnection:
        t = self.cfg.timeout_s
        if route.scheme == "http":           # tests only (insecure_loopback_upstream)
            return http.client.HTTPConnection(route.host, route.port, timeout=t)
        ctx = ssl.create_default_context()
        if self.cfg.upstream_proxy:
            conn = http.client.HTTPSConnection(*self.cfg.upstream_proxy, timeout=t, context=ctx)
            conn.set_tunnel(route.host, route.port)
            return conn
        return http.client.HTTPSConnection(route.host, route.port, timeout=t, context=ctx)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _proxy

    def do_CONNECT(self):
        self._refuse(405, "-", time.monotonic())

    do_OPTIONS = do_TRACE = do_CONNECT


METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler):
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, handler)

    def handle_error(self, request, client_address):     # default prints a traceback (may carry values)
        log.warning("keyproxy: connection error (%s)", type(sys.exc_info()[1]).__name__)


def make_server(cfg: Config, port: int | None = None) -> Server:
    handler = type("SeatHandler", (Handler,), {"cfg": cfg})
    return Server((cfg.listen_host, cfg.listen_port if port is None else port), handler)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="keyproxy", description="per-seat key-injecting reverse proxy")
    ap.add_argument("--config", required=True, help="the seat's keyproxy TOML file")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", stream=sys.stderr)
    try:
        with open(a.config, "rb") as f:
            cfg = load_config(tomllib.load(f))
    except (OSError, tomllib.TOMLDecodeError, ConfigError) as e:
        print(f"keyproxy: refusing to start: {e if isinstance(e, ConfigError) else type(e).__name__}",
              file=sys.stderr)
        return 2
    srv = make_server(cfg)
    log.info("keyproxy seat=%s listening on %s:%s routes=%s", cfg.seat, cfg.listen_host, cfg.listen_port,
             ",".join(sorted(cfg.routes)))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
