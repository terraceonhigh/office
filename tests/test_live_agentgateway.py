"""Live smoke: the real agentgateway binary in front of the real gate (ExtMcp gRPC) and a dummy upstream, all on
127.0.0.1. Opt-in: runs only with OFFICE_SMOKE=1 and OFFICE_AGENTGATEWAY_BIN pointing at an agentgateway release
binary (checked with v1.8.1, linux-amd64). Everything else is local: fresh RS256 test keys from the openssl CLI, a
scratch policy dir and gate DB, and the `office` CLI as a child process. No outside network.

What it proves, through agentgateway itself (SPEC 0.1, 11):
  (a) a seat JWT sees only its allowed tools (mcpAuthorization hides the rest); a wrong-key JWT gets nothing;
  (b) a gated call comes back as a JSON-RPC error (-32603) whose data is the gate's mcp_error; `office call --wait`
      re-sends it, a human approves the exact hash, and the call runs upstream exactly once;
  (c) gate down: the call is denied (failClosed), nothing reaches upstream;
  (d) count caps hold across separate MCP sessions.
The config is generated from deploy/agentgateway/config.example.json and must pass deploy.check_config first.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from live_support import DummyUpstream, RsaKey, free_port, seat_claims, wait_listening

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get("OFFICE_AGENTGATEWAY_BIN", "")

pytestmark = [
    pytest.mark.skipif(os.environ.get("OFFICE_SMOKE") != "1", reason="live smoke: set OFFICE_SMOKE=1"),
    pytest.mark.skipif(not (BIN and os.access(BIN, os.X_OK)),
                       reason="live smoke: set OFFICE_AGENTGATEWAY_BIN to an agentgateway binary"),
]
pytest.importorskip("grpc")

RESEARCHER, COUNTER = "researcher", "counter"
SUBJECT = "dave@example.org"
APPROVER = "carol@example.org"
UPSTREAM_TOOLS = {"chat": ["read_messages", "send_message"], "mail": ["send"], "host": ["shell"]}
COUNTER_POLICY = """
seat = "counter"
sponsor = "erin@example.org"

[[tools]]
target = "chat"
name = "read_messages"
mode = "allow"

[[caps]]
name = "read-rate"
tools = ["chat.read_messages"]
count_max = 2
window_s = 3600
"""


def _start(argv, log: Path, env=None, cwd=None):
    f = open(log, "ab")
    try:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, cwd=cwd,
                                env=env, start_new_session=True)
    finally:
        f.close()


def _stop(p):
    if p is None or p.poll() is not None:
        return
    try:
        os.killpg(p.pid, signal.SIGTERM)
        p.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait(timeout=10)


def _listen_addrs(pid: int) -> set[str]:
    """Every TCP LISTEN socket the process owns, as 'ip:port' (from /proc; `ss` may not be installed)."""
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            t = os.readlink(fd)
        except OSError:
            continue
        if t.startswith("socket:["):
            inodes.add(t[8:-1])
    out = set()
    for fam in ("tcp", "tcp6"):
        for line in Path(f"/proc/{pid}/net/{fam}").read_text().splitlines()[1:]:
            cols = line.split()
            if cols[3] != "0A" or cols[9] not in inodes:          # 0A = LISTEN
                continue
            hexip, hexport = cols[1].split(":")
            raw = bytes.fromhex(hexip)
            if fam == "tcp":
                ip = ".".join(str(b) for b in raw[::-1])
            else:
                words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
                v6 = ipaddress.IPv6Address(b"".join(words))
                ip = str(v6.ipv4_mapped) if v6.ipv4_mapped else f"[{v6}]"
            out.add(f"{ip}:{int(hexport, 16)}")
    return out


class Stack:
    def __init__(self, tmp: Path):
        from deploy.check_config import cel_rules, check, load_policies
        self.tmp = tmp
        self.pdir = tmp / "policies"
        self.pdir.mkdir()
        shutil.copy(ROOT / "deploy" / "policies" / f"{RESEARCHER}.toml", self.pdir)
        (self.pdir / f"{COUNTER}.toml").write_text(COUNTER_POLICY)
        self.db = tmp / "gate.db"
        self.upstream = DummyUpstream(UPSTREAM_TOOLS)
        self.gate_port, self.gw_port = free_port(), free_port()
        self.key, self.other_key = RsaKey(tmp, "office-test-1"), RsaKey(tmp, "not-in-jwks")
        (tmp / "jwks.json").write_text(json.dumps({"keys": [self.key.jwk()]}))

        cfg = json.loads((ROOT / "deploy" / "agentgateway" / "config.example.json").read_text())
        cfg["config"].pop("tracing", None)                              # no collector here
        for k in ("adminAddr", "statsAddr", "readinessAddr"):
            cfg["config"][k] = f"127.0.0.1:{free_port()}"
        (gw_name,) = cfg["gateways"]
        cfg["gateways"][gw_name] = {"port": self.gw_port, "bindAddress": "127.0.0.1"}
        pols = cfg["mcp"]["policies"]
        pols["jwtAuth"]["jwks"]["file"] = str(tmp / "jwks.json")
        policies = load_policies(self.pdir)
        pols["mcpAuthorization"]["rules"] = cel_rules(policies)
        pols["mcpGuardrails"]["processors"][0]["host"] = f"127.0.0.1:{self.gate_port}"
        cfg["mcp"]["targets"] = [{"name": t, "mcp": {"host": self.upstream.url(t)}} for t in UPSTREAM_TOOLS]
        problems = check(cfg, policies)
        assert problems == [], problems
        self.cfg_path = tmp / "agentgateway.json"
        self.cfg_path.write_text(json.dumps(cfg, indent=1))
        v = subprocess.run([BIN, "--validate-only", "-f", str(self.cfg_path)], capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
        assert v.returncode == 0, v.stdout + v.stderr

        self.url = f"http://127.0.0.1:{self.gw_port}/mcp"
        self.gate = self.gw = None
        self.gate_log, self.gw_log = tmp / "gate.log", tmp / "agentgateway.log"
        self.start_gate()
        # Read-only config plus SESSION_KEY: with a writable file and no key, agentgateway 1.8.1 generates a session
        # key and rewrites the config file (as YAML) to store it. The deploy mounts the config read-only too.
        self.cfg_path.chmod(0o444)
        self.cfg_bytes = self.cfg_path.read_bytes()
        gw_env = {**os.environ, "SESSION_KEY": os.urandom(32).hex()}
        self.gw = _start([BIN, "-f", str(self.cfg_path)], self.gw_log, env=gw_env, cwd=tmp)
        wait_listening(self.gw_port, 30, self.gw)
        self.jwts = {}
        for name, claims, key in (
                (RESEARCHER, seat_claims(RESEARCHER, subject=SUBJECT), self.key),
                (COUNTER, seat_claims(COUNTER), self.key),
                ("forged", seat_claims(RESEARCHER), self.other_key)):
            p = tmp / f"{name}.jwt"
            p.write_text(key.sign(claims) + "\n")
            self.jwts[name] = p

    def start_gate(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT), "OFFICE_GATE_DB": str(self.db),
               "OFFICE_POLICY_DIR": str(self.pdir), "OFFICE_GATE_LISTEN": f"127.0.0.1:{self.gate_port}"}
        env.pop("OFFICE_APPROVAL_WEBHOOK", None)
        self.gate = _start([sys.executable, "-m", "gate.extmcp_server"], self.gate_log, env=env, cwd=ROOT)
        wait_listening(self.gate_port, 30, self.gate)

    def stop_gate(self):
        _stop(self.gate)

    def office(self, seat: str, *args: str, timeout=120, background=False):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OFFICE_")}
        env.update(PYTHONPATH=str(ROOT), OFFICE_GATEWAY_URL=self.url, OFFICE_SEAT_JWT_FILE=str(self.jwts[seat]))
        argv = [sys.executable, "-m", "office_bash.cli", *args]
        if background:
            return subprocess.Popen(argv, env=env, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, start_new_session=True)
        r = subprocess.run(argv, env=env, cwd=ROOT, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def raw(self, seat: str):
        """A direct MCP session (office's own transport class), to see the exact JSON-RPC replies."""
        from office_bash.cli import Gateway
        return Gateway(self.url, self.jwts[seat].read_text().strip(), time.monotonic() + 60)

    def close(self):
        _stop(self.gw)
        self.stop_gate()
        self.upstream.close()


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("live-agentgateway"))
    try:
        yield s
    finally:
        s.close()
        if os.environ.get("OFFICE_SMOKE_KEEP"):
            print(f"\nlive smoke files kept in {s.tmp}")


def _store(stack):
    from gate.store import Store
    return Store(stack.db)


def test_00_binds_loopback_only(stack):
    addrs = _listen_addrs(stack.gw.pid)
    assert addrs, "agentgateway has no listening sockets?"
    bad = {a for a in addrs if not (a.startswith("127.0.0.1:") or a.startswith("[::1]:"))}
    assert not bad, f"agentgateway listens beyond loopback: {sorted(bad)}"
    gate_addrs = _listen_addrs(stack.gate.pid)
    assert gate_addrs == {f"127.0.0.1:{stack.gate_port}"}, gate_addrs


def test_01_config_not_rewritten(stack):
    assert stack.cfg_path.read_bytes() == stack.cfg_bytes
    assert "generated a session key" not in stack.gw_log.read_text()


def test_a_tools_are_per_seat_and_hidden(stack):
    rc, out = stack.office(RESEARCHER, "tools")
    assert rc == 0, out
    names = set(out.split())
    assert {"chat_read_messages", "chat_send_message", "mail_send"} <= names, out
    assert "host_shell" not in out
    rc, out = stack.office(COUNTER, "tools")
    assert rc == 0, out
    assert "chat_read_messages" in out
    assert "mail_send" not in out and "chat_send_message" not in out and "host_shell" not in out

    # a hidden tool called by name anyway never reaches upstream. agentgateway 1.8.1 runs mcpGuardrails before the
    # mcpAuthorization rules (mcp/session.rs), so the gate sees it first and denies it (default deny), with an audit row
    before = len(_store(stack).audit())
    rc, out = stack.office(COUNTER, "call", "mail_send", "--args", json.dumps({"to": "x@example.org"}))
    assert rc == 2 and "tool not allowed" in out, out
    rc, out = stack.office(RESEARCHER, "call", "host_shell", "--args", json.dumps({"cmd": "id"}))
    assert rc == 2, out
    assert stack.upstream.count("mail", "send") == 0 and stack.upstream.count("host", "shell") == 0
    rows = _store(stack).audit()[before:]
    assert [(r["actor"], r["target"], r["tool"], r["verdict"]) for r in rows] == [
        (COUNTER, "mail", "send", "deny"), (RESEARCHER, "host", "shell", "deny")], rows
    before = len(_store(stack).audit())

    # a JWT signed by a key the gateway does not trust: transport failure, no call, no audit row
    rc, out = stack.office("forged", "call", "chat_read_messages")
    assert rc == 4, out
    rc, out = stack.office("forged", "tools")
    assert rc == 4, out
    assert len(_store(stack).audit()) == before


def test_b_pending_passthrough_approve_runs_once(stack):
    from gate.core import request_hash
    from gate import approve_cli
    args = {"to": "bob@example.org", "subject": "draft", "body": "Hello Bob"}

    # the exact JSON-RPC error agentgateway hands back for a pending call
    gw = stack.raw(RESEARCHER)
    reply = gw.call("tools/call", {"name": "mail_send", "arguments": args})
    err = reply.get("error")
    print("\npending reply via agentgateway:", json.dumps(reply))
    assert isinstance(err, dict), reply
    # agentgateway 1.8.1 maps the gate's UNKNOWN-coded AuthorizationError to -32603 and passes mcp_error as `data`
    assert err["code"] == -32603 and err["message"] == "approval pending", err
    data = err["data"]
    h = request_hash(RESEARCHER, SUBJECT, "mail", "send", args)
    assert data["status"] == "pending" and data["gate_code"] == -32001 and data["request_hash"] == h, data
    assert re.fullmatch(r"[0-9a-f]{32}", data["approval_id"]) and data["expires_at"]
    first_id = data["approval_id"]
    assert stack.upstream.count("mail", "send") == 0

    # the gate saw the resolved upstream name and target, actor = jwt.sub, subject = jwt.office_subject
    row = _store(stack).approval(first_id)
    assert (row["actor"], row["subject"], row["target"], row["tool"]) == (RESEARCHER, SUBJECT, "mail", "send"), row

    # `office call --wait` keeps re-sending; a human approves that exact hash; it runs once
    p = stack.office(RESEARCHER, "call", "mail_send", "--args", json.dumps(args), "--wait", "60", "--poll", "1",
                     background=True)
    try:
        line = p.stderr.readline()
        m = re.search(r"pending approval ([0-9a-f]{32}) \(hash ([0-9a-f]{64})\)", line)
        assert m, line
        assert m.groups() == (first_id, h)      # the same open approval: identical call, identical hash
        assert approve_cli.main(["--db", str(stack.db), "--policies", str(stack.pdir),
                                 "approve", first_id, "--as", APPROVER]) == 0
        out, err_text = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=10)
    assert p.returncode == 0, out + err_text
    assert "upstream mail.send ran" in out
    assert stack.upstream.count("mail", "send") == 1
    assert _store(stack).approval(first_id)["status"] == "consumed"

    # what upstream received is exactly what the gate hashed (no _meta or other keys added on the way)
    (target, raw), = [(t, r) for t, r in stack.upstream.raw_params if t == "mail"]
    got = json.loads(raw)
    print("params upstream received:", raw.decode())
    assert got["name"] == "send" and got["arguments"] == args
    assert set(got) <= {"name", "arguments", "_meta"}
    assert set(got.get("_meta") or {}) <= {"progressToken"}

    # a replay is a new request: pending again, nothing more upstream
    rc, out = stack.office(RESEARCHER, "call", "mail_send", "--args", json.dumps(args), "--wait", "0")
    assert rc == 3, out
    assert first_id not in out
    assert stack.upstream.count("mail", "send") == 1

    # an argument outside the allow-list: denied by the gate, never upstream
    reply = stack.raw(RESEARCHER).call("tools/call", {"name": "mail_send",
                                                      "arguments": {**args, "to": "evil@elsewhere.example"}})
    print("denied reply via agentgateway:", json.dumps(reply))
    assert reply["error"]["code"] == -32603 and reply["error"]["data"]["status"] == "denied", reply
    assert reply["error"]["data"]["gate_code"] == -32003 and reply["error"]["message"].startswith("argument"), reply
    assert stack.upstream.count("mail", "send") == 1


def test_d_caps_hold_across_sessions(stack):
    a, b = stack.raw(COUNTER), stack.raw(COUNTER)
    a.open()
    b.open()
    assert a.session and b.session and a.session != b.session, (a.session, b.session)
    before = stack.upstream.count("chat", "read_messages")
    r1 = a.call("tools/call", {"name": "chat_read_messages", "arguments": {}})
    r2 = b.call("tools/call", {"name": "chat_read_messages", "arguments": {}})
    assert "result" in r1 and "result" in r2, (r1, r2)
    rc, out = stack.office(COUNTER, "call", "chat_read_messages")       # a third session, a separate process
    assert rc == 2 and "cap read-rate exceeded" in out, out
    r4 = a.call("tools/call", {"name": "chat_read_messages", "arguments": {}})
    print("\ncap reply via agentgateway:", json.dumps(r4))
    assert r4["error"]["message"] == "cap read-rate exceeded" and r4["error"]["data"]["cap_exceeded"] is True, r4
    assert stack.upstream.count("chat", "read_messages") == before + 2
    rows = [r for r in _store(stack).audit(actor=COUNTER) if r["tool"] == "read_messages"]
    assert [r["verdict"] for r in rows] == ["allow", "allow", "deny", "deny"], rows


def test_z_gate_down_fails_closed(stack):
    rc, out = stack.office(RESEARCHER, "call", "chat_read_messages")
    assert rc == 0, out
    before = stack.upstream.count("chat", "read_messages")
    stack.stop_gate()
    try:
        reply = stack.raw(RESEARCHER).call("tools/call", {"name": "chat_read_messages", "arguments": {}})
        print("\ngate-down reply via agentgateway:", json.dumps(reply))
        assert reply.get("error") == {"code": -32603, "message": "guardrail check failed"}, reply
        rc, out = stack.office(RESEARCHER, "call", "chat_read_messages")
        assert rc == 2, out
        assert stack.upstream.count("chat", "read_messages") == before
    finally:
        stack.start_gate()
    rc, out = stack.office(RESEARCHER, "call", "chat_read_messages")
    assert rc == 0, out
    # SESSION_KEY was used: session ids are encrypted, not agentgateway's plain base64 JSON ("eyJ...")
    ids = set(re.findall(r"mcp\.session\.id=(\S+)", stack.gw_log.read_text()))
    long_ids = {i for i in ids if len(i) > 36}
    assert long_ids and not any(i.startswith("eyJ") for i in long_ids), sorted(ids)[:3]
