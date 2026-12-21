"""keyproxy: key injection, seat Authorization stripped, unknown routes refused, SSE passthrough, no key in logs,
header-injection and path-traversal attempts. Network-free: a plain-HTTP fake upstream on 127.0.0.1."""
import http.client
import json
import logging
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from keyproxy.server import ConfigError, load_config, make_server

KEY = "sk-or-v1-SENTINELKEY0123456789abcdef"
BODY_SENTINEL = "BODYSENTINEL-c0ffee"


class Upstream:
    """A fake upstream that records what it got and answers per path."""

    def __init__(self):
        self.hits = []
        self.release = threading.Event()
        up = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                up.hits.append({"method": self.command, "path": self.path, "headers": self.headers.items(),
                                "body": body})
                if self.path.endswith("/sse"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for ev in (b"data: one\n\n", None, b"data: two\n\n"):
                        if ev is None:
                            assert up.release.wait(10), "client never saw event one: proxy buffered the stream"
                            continue
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(ev), ev))
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")
                    return
                out = json.dumps({"ok": True, "path": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.send_header("Set-Cookie", "upstream=1")
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = do_DELETE = _any

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.release.set()
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def upstream():
    u = Upstream()
    yield u
    u.close()


def _keyfile(tmp_path, name="openrouter.key", content=KEY + "\n", mode=0o600):
    p = tmp_path / name
    p.write_text(content)
    p.chmod(mode)
    return str(p)


def _cfg(tmp_path, port, **route_extra):
    route = {"upstream": f"http://127.0.0.1:{port}/api", "key_file": _keyfile(tmp_path), **route_extra}
    return {"seat": "researcher", "listen": "127.0.0.1:9081", "routes": {"openrouter": route}}


@pytest.fixture
def proxy(tmp_path, upstream):
    cfg = load_config(_cfg(tmp_path, upstream.port), insecure_loopback_upstream=True)
    srv = make_server(cfg, port=0)
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()
    finally:
        c.close()


def raw(port, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(data)
        out = b""
        while True:
            b = s.recv(65536)
            if not b:
                return out
            out += b


def auth_headers(hit):
    return [v for k, v in hit["headers"] if k.lower() == "authorization"]


# --- injection and stripping -------------------------------------------------------------------------

def test_injects_key_and_maps_route_to_upstream_base(proxy, upstream):
    st, h, body = req(proxy, "POST", "/openrouter/v1/chat/completions?x=1", body=b'{"model":"m"}',
                      headers={"Content-Type": "application/json"})
    assert st == 200, body
    hit = upstream.hits[-1]
    assert hit["path"] == "/api/v1/chat/completions?x=1"
    assert auth_headers(hit) == [f"Bearer {KEY}"]
    assert hit["body"] == b'{"model":"m"}'
    assert dict((k.lower(), v) for k, v in hit["headers"])["host"] == f"127.0.0.1:{upstream.port}"
    assert "set-cookie" not in {k.lower() for k in h}


def test_seat_authorization_and_other_credentials_stripped(proxy, upstream):
    st, _, _ = req(proxy, "GET", "/openrouter/v1/models",
                   headers={"Authorization": "Bearer seat-placeholder", "X-Api-Key": "seat-x",
                            "Proxy-Authorization": "Basic Zm9v", "Cookie": "a=b", "X-Keep": "yes"})
    assert st == 200
    hit = upstream.hits[-1]
    names = [k.lower() for k, _ in hit["headers"]]
    assert auth_headers(hit) == [f"Bearer {KEY}"]
    assert "x-api-key" not in names and "proxy-authorization" not in names and "cookie" not in names
    assert ("X-Keep", "yes") in hit["headers"]
    assert not any("seat-placeholder" in v or "seat-x" in v for _, v in hit["headers"])


def test_duplicate_and_lowercase_authorization_all_stripped(proxy, upstream):
    out = raw(proxy, b"GET /openrouter/v1/models HTTP/1.1\r\nHost: x\r\nauthorization: Bearer one\r\n"
                     b"AUTHORIZATION: Bearer two\r\nConnection: close\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 200")
    assert auth_headers(upstream.hits[-1]) == [f"Bearer {KEY}"]


def test_connection_named_headers_are_dropped(proxy, upstream):
    st, _, _ = req(proxy, "GET", "/openrouter/v1/models", headers={"Connection": "X-Secret-Hop", "X-Secret-Hop": "1"})
    assert st == 200
    assert "x-secret-hop" not in [k.lower() for k, _ in upstream.hits[-1]["headers"]]


def test_custom_key_header_no_scheme(tmp_path, upstream):
    cfg = load_config(_cfg(tmp_path, upstream.port, header="x-api-key"), insecure_loopback_upstream=True)
    srv = make_server(cfg, port=0)
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    try:
        st, _, _ = req(srv.server_address[1], "GET", "/openrouter/v1/models", headers={"x-api-key": "seat"})
        assert st == 200
        hit = upstream.hits[-1]
        assert [v for k, v in hit["headers"] if k.lower() == "x-api-key"] == [KEY]
        assert auth_headers(hit) == []
    finally:
        srv.shutdown()
        srv.server_close()


# --- refusals ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/", "/anthropic/v1/messages", "/openrouterx/v1/models", "/OPENROUTER/v1/models",
                                  "/openrouter.evil/v1"])
def test_unknown_route_refused(proxy, upstream, path):
    st, _, _ = req(proxy, "GET", path)
    assert st == 404
    assert upstream.hits == []


@pytest.mark.parametrize("target", [
    "/openrouter/../openrouter/v1/models", "/openrouter/v1/../../keys", "/openrouter/./v1",
    "/openrouter/%2e%2e/%2e%2e/keys", "/openrouter/%2E%2E/x", "/openrouter/v1%2f..%2fkeys", "/openrouter/v1%5Ckeys",
    "/openrouter/v1//models", "/openrouter/%252e%252e/x", "//openrouter/v1/models", "/openrouter/v1/%00",
    "/../openrouter/v1", "/%2e%2e/openrouter/v1",
])
def test_path_traversal_refused(proxy, upstream, target):
    out = raw(proxy, f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    status = int(out.split(b" ", 2)[1])
    assert status in (400, 404), out[:80]
    assert upstream.hits == []


@pytest.mark.parametrize("line", [b"GET http://evil.example/openrouter/v1 HTTP/1.1",
                                  b"CONNECT openrouter.ai:443 HTTP/1.1", b"OPTIONS * HTTP/1.1"])
def test_absolute_form_connect_and_star_refused(proxy, upstream, line):
    out = raw(proxy, line + b"\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert int(out.split(b" ", 2)[1]) in (400, 404, 405)
    assert upstream.hits == []


@pytest.mark.parametrize("name", ["..", "a/b", "", ".x", "Open", "a b", "x" * 65, "a\nb"])
def test_bad_route_names_refused_at_load(tmp_path, name):
    with pytest.raises(ConfigError):
        load_config({"routes": {name: {"upstream": "https://openrouter.ai/api", "key_file": _keyfile(tmp_path)}}})


@pytest.mark.parametrize("upstream_url", ["http://openrouter.ai/api", "https://openrouter.ai/api/../x",
                                          "https://u:p@openrouter.ai/api", "https://openrouter.ai/api?k=1",
                                          "https://openrouter.ai/%2e%2e", "ftp://openrouter.ai", "https:///api"])
def test_bad_upstreams_refused_at_load(tmp_path, upstream_url):
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": upstream_url, "key_file": _keyfile(tmp_path)}}})


def test_plain_http_upstream_needs_the_test_only_switch(tmp_path):
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": "http://127.0.0.1:1/api", "key_file": _keyfile(tmp_path)}}})


def test_unknown_config_keys_refused(tmp_path):
    base = {"routes": {"r": {"upstream": "https://openrouter.ai/api", "key_file": _keyfile(tmp_path)}}}
    with pytest.raises(ConfigError):
        load_config({**base, "insecure": True})
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {**base["routes"]["r"], "allow_http": True}}})


@pytest.mark.parametrize("content,mode", [
    (KEY + "\n", 0o644), (KEY + "\n", 0o640), ("", 0o600), (KEY + "\r\nX-Evil: 1\n", 0o600),
    (KEY + " extra\n", 0o600), ("sk\x00x\n", 0o600), ("ключ\n", 0o600),
])
def test_bad_key_files_refused_at_load(tmp_path, content, mode):
    kf = _keyfile(tmp_path, content=content, mode=mode)
    with pytest.raises(ConfigError) as e:
        load_config({"routes": {"r": {"upstream": "https://openrouter.ai/api", "key_file": kf}}})
    assert KEY not in str(e.value)


def test_symlinked_key_file_refused(tmp_path):
    real = _keyfile(tmp_path)
    link = tmp_path / "link.key"
    link.symlink_to(real)
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": "https://openrouter.ai/api", "key_file": str(link)}}})


def test_key_file_loosened_after_start_fails_closed(tmp_path, upstream, proxy):
    os.chmod(tmp_path / "openrouter.key", 0o644)
    st, _, body = req(proxy, "GET", "/openrouter/v1/models")
    assert st == 503 and KEY.encode() not in body
    assert upstream.hits == []


def test_chunked_request_body_refused(proxy, upstream):
    out = raw(proxy, b"POST /openrouter/v1/chat HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
                     b"Connection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 411")
    assert upstream.hits == []


def test_body_cap(tmp_path, upstream):
    cfg = load_config({**_cfg(tmp_path, upstream.port), "max_body_bytes": 10}, insecure_loopback_upstream=True)
    srv = make_server(cfg, port=0)
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    try:
        st, _, _ = req(srv.server_address[1], "POST", "/openrouter/v1/chat", body=b"x" * 11)
        assert st == 413 and upstream.hits == []
    finally:
        srv.shutdown()
        srv.server_close()


# --- header injection --------------------------------------------------------------------------------

@pytest.mark.parametrize("hdrs", [
    b"X-A: ok\r\n Authorization: Bearer folded\r\n",            # obs-fold continuation
    b"X-A: a\rAuthorization: Bearer smuggled\r\n",               # bare CR inside a value
    b"X-A: a\x00b\r\n",                                          # NUL
    b"Bad Name: x\r\n",                                          # space in a header name
])
def test_header_injection_attempts_refused(proxy, upstream, hdrs):
    out = raw(proxy, b"GET /openrouter/v1/models HTTP/1.1\r\nHost: x\r\n" + hdrs + b"Connection: close\r\n\r\n")
    status = int(out.split(b" ", 2)[1])
    if status == 200:     # the parser split it into separate headers: then only the proxy's key may arrive
        assert auth_headers(upstream.hits[-1]) == [f"Bearer {KEY}"]
        for _, v in upstream.hits[-1]["headers"]:
            assert "\r" not in v and "\n" not in v and "\x00" not in v and "smuggled" not in v
    else:
        assert status == 400
        assert upstream.hits == []


def test_crlf_in_query_or_encoded_crlf_not_turned_into_headers(proxy, upstream):
    st, _, _ = req(proxy, "GET", "/openrouter/v1/models?q=%0d%0aX-Evil:%201")
    assert st == 200
    hit = upstream.hits[-1]
    assert "x-evil" not in [k.lower() for k, _ in hit["headers"]]


# --- streaming ---------------------------------------------------------------------------------------

def test_sse_streams_event_by_event(proxy, upstream):
    c = http.client.HTTPConnection("127.0.0.1", proxy, timeout=10)
    try:
        c.request("POST", "/openrouter/v1/sse", body=b"{}", headers={"Accept": "text/event-stream"})
        r = c.getresponse()
        assert r.status == 200
        assert r.getheader("Content-Type") == "text/event-stream"
        got = b""
        deadline = time.monotonic() + 5
        while b"data: one\n\n" not in got:
            assert time.monotonic() < deadline
            got += r.read1(65536)
        assert b"two" not in got          # upstream is still holding event two
        upstream.release.set()
        got += r.read()
        assert got == b"data: one\n\ndata: two\n\n"
    finally:
        c.close()
    assert auth_headers(upstream.hits[-1]) == [f"Bearer {KEY}"]


# --- logs --------------------------------------------------------------------------------------------

def test_key_and_body_never_logged(proxy, upstream, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    req(proxy, "POST", "/openrouter/v1/chat/completions?secretq=1", body=BODY_SENTINEL.encode(),
        headers={"Authorization": "Bearer seat-placeholder"})
    req(proxy, "GET", "/nope/" + BODY_SENTINEL)
    raw(proxy, b"GARBAGE " + BODY_SENTINEL.encode() + b"\r\n\r\n")
    upstream.srv.shutdown()          # upstream down: a 502 path with an exception
    upstream.srv.server_close()
    st, _, body = req(proxy, "POST", "/openrouter/v1/chat", body=BODY_SENTINEL.encode())
    assert st == 502 and KEY.encode() not in body and BODY_SENTINEL.encode() not in body
    deadline = time.monotonic() + 3          # the log line is written after the answer is sent
    while "status=502" not in caplog.text:
        assert time.monotonic() < deadline, "no 502 log line"
        time.sleep(0.02)
    assert "error=ConnectionRefusedError" in caplog.text
    out, err = capfd.readouterr()
    logs = caplog.text + out + err
    assert "route=openrouter" in caplog.text
    for secret in (KEY, BODY_SENTINEL, "seat-placeholder", "secretq", "chat/completions"):
        assert secret not in logs


def test_main_refuses_bad_config_without_echoing_key(tmp_path, capsys):
    from keyproxy.server import main
    kf = _keyfile(tmp_path, mode=0o644)
    cfg = tmp_path / "seat.toml"
    cfg.write_text(f'[routes.openrouter]\nupstream = "https://openrouter.ai/api"\nkey_file = "{kf}"\n')
    assert main(["--config", str(cfg)]) == 2
    assert KEY not in capsys.readouterr().err


# --- the opencode launcher config points at the proxy ------------------------------------------------

def test_opencode_openrouter_provider_uses_proxy_baseurl():
    from pathlib import Path
    cfg = json.loads((Path(__file__).resolve().parent.parent / "launchers" / "opencode" / "office.json").read_text())
    s = cfg["providers"]["openrouter"]["settings"]
    assert s["baseURL"].startswith("http://127.0.0.1:") and s["baseURL"].endswith("/openrouter/v1")
    assert not s.get("apiKey", "").startswith("sk-")


# --- adversarial review regressions ------------------------------------------------------------------

def test_fifo_key_file_refused_without_hanging(tmp_path):
    kf = tmp_path / "fifo.key"
    os.mkfifo(kf, 0o600)
    t0 = time.monotonic()
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": "https://openrouter.ai/api", "key_file": str(kf)}}})
    assert time.monotonic() - t0 < 2


@pytest.mark.parametrize("extra", [{"listen": "127.0.0.1:99999"}, {"upstream_proxy": "http://egress:99999"}])
def test_bad_ports_are_config_errors(tmp_path, extra):
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": "https://openrouter.ai/api", "key_file": _keyfile(tmp_path)}},
                     **extra})
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": "https://openrouter.ai:99999/api", "key_file": _keyfile(tmp_path)}}})


@pytest.mark.parametrize("header", ["Host", "Content-Length", "Transfer-Encoding", "Connection"])
def test_key_header_cannot_be_hop_by_hop(tmp_path, header):
    with pytest.raises(ConfigError):
        load_config({"routes": {"r": {"upstream": "https://openrouter.ai/api", "key_file": _keyfile(tmp_path),
                                      "header": header}}})


def test_non_ascii_digit_content_length_gets_400(proxy, upstream):
    out = raw(proxy, b"POST /openrouter/v1/chat HTTP/1.1\r\nHost: x\r\nContent-Length: \xb2\r\n"
                     b"Connection: close\r\n\r\nab")
    assert out.startswith(b"HTTP/1.1 400")
    assert upstream.hits == []


def test_any_transfer_encoding_refused_even_if_chunked_is_not_first(proxy, upstream):
    out = raw(proxy, b"POST /openrouter/v1/chat HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n"
                     b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab")
    assert out.startswith(b"HTTP/1.1 411")
    assert upstream.hits == []


@pytest.mark.parametrize("target", ["/openrouter/v1/..;/x", "/openrouter/.;a/v1", "/openrouter/v1/%2e%2e;/x"])
def test_dot_segments_with_path_params_refused(proxy, upstream, target):
    out = raw(proxy, f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    assert out.startswith(b"HTTP/1.1 400")
    assert upstream.hits == []
