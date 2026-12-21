"""End to end, local processes only: seat -> office.bash -> `office` CLI -> gateway -> gate (ExtMcp) -> upstream.

A fake seat drives the real office.bash stdio server (a child process). Its bash commands run the real `office` CLI
(another child process), which speaks MCP streamable HTTP to a stand-in for agentgateway on 127.0.0.1 (no outside
network). The stand-in does only what agentgateway does for Office: it maps the bearer JWT to `sub` itself (never
from the body), hides tools the seat's policy doesn't list, splits `<target>_<tool>` on the first `_`, hands the raw
params to the real gate.extmcp_server.ExtMcpService with metadata {actor: jwt.sub}, translates an AuthorizationError
the way agentgateway v1.8.1 does (checked live, tests/test_live_agentgateway.py: code UNKNOWN -> JSON-RPC error
-32603 with message = reason and data = mcp_error; any other code on tools/call -> an isError tool result carrying
only the reason), and on Pass runs a fake upstream tool that counts its calls. The gate uses the
shipped example policy (deploy/policies/researcher.toml) and a real SQLite store; the human's yes goes through the
real approver CLI (gate.approve_cli). SPEC sections 0.1, 2, 3, invariants 2, 3, 9, 11.

Needs grpcio/protobuf (the ExtMcp adapter's own dependencies); skipped without them.
"""
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("grpc")
pytest.importorskip("google.protobuf")

ROOT = Path(__file__).resolve().parent.parent
SEAT = "researcher"
SPONSOR = "alice@example.org"
APPROVER = "carol@example.org"
TOKENS = {"tok-researcher": {"sub": SEAT}}            # the gateway's JWT check, reduced to a table
UPSTREAM_TOOLS = {"chat": ["read_messages", "send_message"], "mail": ["send"], "host": ["shell"]}


class FakeGateway:
    def __init__(self, gate):
        from google.protobuf import struct_pb2
        from gate.extmcp_server import ExtMcpService, pb
        self.gate, self.pb, self.struct_pb2 = gate, pb, struct_pb2
        self.service = ExtMcpService(gate)
        self.upstream_calls: list[tuple[str, str, dict]] = []
        gw = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):  # noqa: N802
                auth = self.headers.get("Authorization", "")
                claims = TOKENS.get(auth[7:]) if auth.startswith("Bearer ") else None
                if claims is None:
                    return self._send(401, b"")
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                msg = json.loads(body)
                if "id" not in msg:
                    return self._send(202, b"")
                reply = gw.handle(claims, msg)
                self._send(200, json.dumps(reply).encode(), {"Mcp-Session-Id": "s-1"})

            def _send(self, status, data, headers=None):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def handle(self, claims, msg):
        mid, method, params = msg["id"], msg["method"], msg.get("params") or {}
        ok = lambda result: {"jsonrpc": "2.0", "id": mid, "result": result}  # noqa: E731
        if method == "initialize":
            return ok({"protocolVersion": params.get("protocolVersion"), "capabilities": {"tools": {}},
                       "serverInfo": {"name": "fake-agentgateway", "version": "0"}})
        if method == "tools/list":      # mcpAuthorization: tools the seat may not call are hidden
            tools = []
            for target, names in UPSTREAM_TOOLS.items():
                visible = self.gate.filter_tools(claims["sub"], target, [{"name": n} for n in names])
                tools += [{"name": f"{target}_{t['name']}", "description": f"{target} {t['name']}",
                           "inputSchema": {"type": "object"}} for t in visible]
            return ok({"tools": tools})
        if method != "tools/call":
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}
        target, _, tool = str(params.get("name")).partition("_")
        if tool not in UPSTREAM_TOOLS.get(target, []):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool"}}
        upstream_params = {**params, "name": tool}       # agentgateway forwards the resolved upstream name
        meta = self.struct_pb2.Struct()
        meta.update({"actor": claims["sub"]} | ({"subject": claims["office_subject"]}
                                                 if "office_subject" in claims else {}))
        req = self.pb.McpRequest(service_names=[target], method="tools/call", metadata_context=meta,
                                 mcp_request=json.dumps(upstream_params).encode())
        res = self.service.CheckRequest(req, None)
        if res.WhichOneof("result") == "error":
            e = res.error
            if e.code != self.pb.AuthorizationError.UNKNOWN:          # agentgateway 1.8.1 tool_error_body
                return ok({"content": [{"type": "text", "text": e.reason}], "isError": True})
            data = json.loads(e.mcp_error) if e.HasField("mcp_error") else None
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": e.reason,
                                                           **({"data": data} if data is not None else {})}}
        assert res.WhichOneof("result") == "pass", res
        self.upstream_calls.append((target, tool, upstream_params.get("arguments")))
        return ok({"content": [{"type": "text", "text": f"upstream {target}.{tool} ran"}], "isError": False})


class StdioSeat:
    """The fake seat: talks MCP over stdio to a real office.bash server child process."""

    def __init__(self, seat_root: Path):
        self.p = subprocess.Popen(
            [sys.executable, "-m", "office_bash.server", "--seat-root", str(seat_root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.q: queue.Queue = queue.Queue()
        threading.Thread(target=lambda: [self.q.put(l) for l in self.p.stdout], daemon=True).start()
        self.n = 0

    def rpc(self, method, params=None, timeout=90):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}) + "\n")
        self.p.stdin.flush()
        while True:
            msg = json.loads(self.q.get(timeout=timeout))     # queue.Empty fails the test instead of hanging
            if msg.get("id") == self.n:
                return msg

    def bash(self, command):
        r = self.rpc("tools/call", {"name": "bash", "arguments": {"command": command, "timeout_s": 60}})
        return r["result"]["content"][0]["text"]

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:  # noqa: BLE001
            self.p.kill()


@pytest.fixture
def office(tmp_path):
    from gate.core import Gate
    from gate.policy import DirPolicySource
    from gate.store import Store
    pdir = tmp_path / "policies"
    pdir.mkdir()
    shutil.copy(ROOT / "deploy" / "policies" / f"{SEAT}.toml", pdir)
    db = tmp_path / "gate.db"
    gate = Gate(DirPolicySource(pdir), Store(db))
    gw = FakeGateway(gate)
    gw.thread.start()
    seat_root = tmp_path / "seat"
    (seat_root / "workspace").mkdir(parents=True)
    jwt = tmp_path / "seat.jwt"           # stands in for the read-only /run/office/seat.jwt mount
    jwt.write_text("tok-researcher\n")
    seat = StdioSeat(seat_root)
    # office.bash's env filter drops *JWT* names (OFFICE_SEAT_JWT_FILE too), and bash -l may reset PATH; in the
    # image `office` is /usr/local/bin/office and the JWT is at its default path. Here both are given inline.
    prefix = (f"OFFICE_SEAT_JWT_FILE={shlex.quote(str(jwt))} OFFICE_GATEWAY_URL={shlex.quote(gw.url)} "
              f"PYTHONPATH={shlex.quote(str(ROOT))} {shlex.quote(sys.executable)} -m office_bash.cli")

    def run_office(args: str) -> tuple[int, str]:
        out = seat.bash(f"{prefix} {args}; echo \"office-exit=$?\"")
        m = re.search(r"office-exit=(\d+)", out)
        assert m, out
        return int(m.group(1)), out

    try:
        yield {"gate": gate, "store": gate.store, "gw": gw, "seat": seat, "run": run_office, "db": db,
               "pdir": pdir, "seat_root": seat_root}
    finally:
        seat.close()
        gw.httpd.shutdown()
        gw.httpd.server_close()


def _approve_cli(o, approval_id, approver):
    from gate import approve_cli
    return approve_cli.main(["--db", str(o["db"]), "--policies", str(o["pdir"]),
                             "approve", approval_id, "--as", approver])


def test_gated_call_held_approved_once_replay_refused_all_audited(office):
    from gate.core import request_hash
    o = office
    seat, run, store, gw = o["seat"], o["run"], o["store"], o["gw"]

    hello = seat.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "fake-seat", "version": "0"}})
    assert hello["result"]["serverInfo"]["name"] == "office"
    assert [t["name"] for t in seat.rpc("tools/list")["result"]["tools"]] == ["bash"]

    # the seat sees only what its policy lists; host.shell (mode deny) is hidden
    rc, out = run("tools")
    assert rc == 0, out
    assert "mail_send" in out and "chat_send_message" in out and "host_shell" not in out

    args = {"to": "bob@example.org", "subject": "draft", "body": "Hello Bob"}
    call = f"call mail_send --args {shlex.quote(json.dumps(args))} --wait 0"

    # 1. the gate holds it: pending, nothing ran upstream
    rc, out = run(call)
    assert rc == 3, out
    m = re.search(r"pending approval ([0-9a-f]{32}) \(hash ([0-9a-f]{64})\)", out)
    assert m, out
    aid, h = m.groups()
    assert h == request_hash(SEAT, SPONSOR, "mail", "send", args)       # subject = policy sponsor, not from args
    row = store.approval(aid)
    assert row["status"] == "pending" and row["request_hash"] == h and json.loads(row["arguments_json"]) == args
    assert gw.upstream_calls == []

    # the seat can't approve itself, even through the approver CLI
    assert _approve_cli(o, aid, SEAT) == 2
    assert store.approval(aid)["status"] == "pending"

    # 2. a human approves that exact hash
    assert _approve_cli(o, aid, APPROVER) == 0
    assert store.approval(aid)["status"] == "approved"

    # a changed argument is a different request: still held, the yes is untouched
    rc, out = run(f"call mail_send --args {shlex.quote(json.dumps({**args, 'body': 'Hello Bob!!'}))} --wait 0")
    assert rc == 3, out
    assert aid not in out
    assert store.approval(aid)["status"] == "approved" and gw.upstream_calls == []

    # 3. the identical call runs, exactly once
    rc, out = run(call)
    assert rc == 0, out
    assert "upstream mail.send ran" in out
    assert gw.upstream_calls == [("mail", "send", args)]
    assert store.approval(aid)["status"] == "consumed"

    # 4. a replay is not allowed: it is a new request needing a new yes, and nothing runs upstream
    rc, out = run(call)
    assert rc == 3, out
    m2 = re.search(r"pending approval ([0-9a-f]{32})", out)
    assert m2 and m2.group(1) != aid
    assert gw.upstream_calls == [("mail", "send", args)]

    # an argument outside the allow-list is denied outright (exit 2), and never reaches upstream
    rc, out = run(f"call mail_send --args {shlex.quote(json.dumps({**args, 'to': 'evil@elsewhere.example'}))}")
    assert rc == 2 and "denied" in out, out
    assert len(gw.upstream_calls) == 1

    # all of it audited, with actor and subject on every row and the approver on the approval-allowed call
    rows = store.audit(actor=SEAT)
    assert rows and all(r["actor"] == SEAT and r["subject"] == SPONSOR for r in rows)
    exact = [r for r in rows if r["request_hash"] == h]
    assert [r["verdict"] for r in exact] == ["pending", "allow", "pending"]
    allow = exact[1]
    assert allow["approver"] == APPROVER and allow["approval_id"] == aid and allow["tool"] == "send"
    assert all(r["approver"] is None for r in rows if r is not allow)
    assert [r["verdict"] for r in rows].count("allow") == 1
    assert any(r["verdict"] == "deny" and r["reason"].startswith("argument to") for r in rows)

    # and office.bash logged every command it ran
    log = (o["seat_root"] / "scratch" / "office-bash" / "commands.jsonl").read_text().splitlines()
    assert len(log) == 6 and all("office_bash.cli" in json.loads(l)["command"] for l in log)


def test_unknown_jwt_is_a_transport_failure_not_a_call(office, tmp_path):
    o = office
    bad = tmp_path / "bad.jwt"
    bad.write_text("tok-nobody\n")
    out = o["seat"].bash(f"OFFICE_SEAT_JWT_FILE={shlex.quote(str(bad))} OFFICE_GATEWAY_URL={shlex.quote(o['gw'].url)} "
                         f"PYTHONPATH={shlex.quote(str(ROOT))} {shlex.quote(sys.executable)} -m office_bash.cli "
                         f"call mail_send --args '{{}}'; echo \"office-exit=$?\"")
    assert "office-exit=4" in out, out
    assert o["gw"].upstream_calls == [] and o["store"].audit() == []
