"""Live smoke: lifting an absolute deny entry through the real agentgateway, in fully autonomous mode (invariant 20).

Opt-in like test_live_agentgateway.py (OFFICE_SMOKE=1, OFFICE_AGENTGATEWAY_BIN). Everything is local and sandboxed:
tmp dirs, a dummy upstream on 127.0.0.1 (no real tools), fresh test keys, no outside network.

The bench is deploy/profiles/autonomous.example.toml: no human anywhere. The seat calls host.shell, an absolute deny
entry; it petitions; an agent trial judge refers it up; the agent supreme bench votes it through by quorum on the
exact request hash; the call then runs once on the dummy upstream and the audit row says autonomous. Along the way:
the tool stays hidden from tools/list (the lift rule needs a mark only a lifted call's Pass carries), and the gateway
refuses it while unlifted, after use, and for other arguments.
"""
from __future__ import annotations

import json
import os
import shutil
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

PROFILE = ROOT / "deploy" / "profiles"
SEAT, JUDGES = "worker", ("judge-a", "judge-b", "judge-c")
UPSTREAM_TOOLS = {"chat": ["read_messages", "send_message"], "host": ["shell"]}


def _start(argv, log: Path, env=None, cwd=None):
    fh = open(log, "wb")  # noqa: SIM115 - kept open for the child's lifetime
    return subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, cwd=cwd,
                            start_new_session=True)


def _stop(p):
    if p is None or p.poll() is not None:
        return
    p.terminate()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(10)


class Stack:
    def __init__(self, tmp: Path):
        from deploy.check_config import cel_rules, check, load_policies
        from gate.bench import load_bench
        self.tmp, self.pdir, self.db = tmp, tmp / "policies", tmp / "gate.db"
        self.pdir.mkdir()
        shutil.copy(PROFILE / "autonomous-worker.example.toml", self.pdir / f"{SEAT}.toml")
        for j in JUDGES:
            (self.pdir / f"{j}.toml").write_text(f'seat = "{j}"\nsponsor = "{j}"\n\n[[tools]]\ntarget = "chat"\n'
                                                 'name = "read_messages"\nmode = "allow"\n')
        self.bench, self.keyfile = tmp / "bench.toml", tmp / "gate.key"
        shutil.copy(PROFILE / "autonomous.example.toml", self.bench)
        self.keyfile.write_bytes(os.urandom(32).hex().encode())
        self.keyfile.chmod(0o600)
        self.upstream = DummyUpstream(UPSTREAM_TOOLS)
        self.gate_port, self.gw_port, self.target_port = free_port(), free_port(), free_port()
        self.key = RsaKey(tmp, "office-test-1")
        (tmp / "jwks.json").write_text(json.dumps({"keys": [self.key.jwk()]}))
        cfg = json.loads((ROOT / "deploy" / "agentgateway" / "config.example.json").read_text())
        cfg["config"].pop("tracing", None)
        for k in ("adminAddr", "statsAddr", "readinessAddr"):
            cfg["config"][k] = f"127.0.0.1:{free_port()}"
        (gw_name,) = cfg["gateways"]
        cfg["gateways"][gw_name] = {"port": self.gw_port, "bindAddress": "127.0.0.1"}
        pols = cfg["mcp"]["policies"]
        pols["jwtAuth"]["jwks"]["file"] = str(tmp / "jwks.json")
        policies, bench = load_policies(self.pdir), load_bench(self.bench)
        pols["mcpAuthorization"]["rules"] = cel_rules(policies, bench)
        pols["mcpGuardrails"]["processors"][0]["host"] = f"127.0.0.1:{self.gate_port}"
        cfg["mcp"]["targets"] = [{"name": t, "mcp": {"host": self.upstream.url(t)}} for t in UPSTREAM_TOOLS]
        cfg["mcp"]["targets"].append({"name": "office", "mcp": {"host": f"http://127.0.0.1:{self.target_port}/mcp"}})
        assert check(cfg, policies, bench) == []
        self.cfg_path = tmp / "agentgateway.json"
        self.cfg_path.write_text(json.dumps(cfg, indent=1))
        v = subprocess.run([BIN, "--validate-only", "-f", str(self.cfg_path)], capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL, cwd=tmp)
        assert v.returncode == 0, v.stdout + v.stderr
        self.cfg_path.chmod(0o444)
        self.url = f"http://127.0.0.1:{self.gw_port}/mcp"
        self.gate = self.gw = None
        self.gate_log, self.gw_log = tmp / "gate.log", tmp / "agentgateway.log"
        env = {**os.environ, "PYTHONPATH": str(ROOT), "OFFICE_GATE_DB": str(self.db),
               "OFFICE_POLICY_DIR": str(self.pdir), "OFFICE_GATE_LISTEN": f"127.0.0.1:{self.gate_port}",
               "OFFICE_BENCH_FILE": str(self.bench), "OFFICE_GATE_KEY_FILE": str(self.keyfile),
               "OFFICE_TARGET_LISTEN": f"127.0.0.1:{self.target_port}"}
        env.pop("OFFICE_APPROVAL_WEBHOOK", None)
        self.gate = _start([sys.executable, "-m", "gate.extmcp_server"], self.gate_log, env=env, cwd=ROOT)
        wait_listening(self.gate_port, 30, self.gate)
        self.gw = _start([BIN, "-f", str(self.cfg_path)], self.gw_log,
                         env={**os.environ, "SESSION_KEY": os.urandom(32).hex()}, cwd=tmp)
        wait_listening(self.gw_port, 30, self.gw)
        self.jwts = {}
        for name in (SEAT, *JUDGES):
            p = tmp / f"{name}.jwt"
            p.write_text(self.key.sign(seat_claims(name)) + "\n")
            self.jwts[name] = p

    def office(self, seat, *args, timeout=60):
        env = {k: v for k, v in os.environ.items() if not k.startswith("OFFICE_")}
        env.update(PYTHONPATH=str(ROOT), OFFICE_GATEWAY_URL=self.url, OFFICE_SEAT_JWT_FILE=str(self.jwts[seat]))
        r = subprocess.run([sys.executable, "-m", "office_bash.cli", *args], env=env, cwd=ROOT, capture_output=True,
                           text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def raw(self, seat):
        from office_bash.cli import Gateway
        return Gateway(self.url, self.jwts[seat].read_text().strip(), time.monotonic() + 60)

    def close(self):
        _stop(self.gw)
        _stop(self.gate)
        self.upstream.close()


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("live-lift"))
    try:
        yield s
    finally:
        s.close()


def test_autonomous_lift_end_to_end(stack):
    from gate.store import Store
    assert "FULLY AUTONOMOUS MODE" in stack.gate_log.read_text()
    names = [t["name"] for t in stack.raw(SEAT).call("tools/list", {})["result"]["tools"]]
    assert "host_shell" not in names and "chat_read_messages" in names, names       # the lift rule hides it
    args = {"cmd": "uptime"}
    reply = stack.raw(SEAT).call("tools/call", {"name": "host_shell", "arguments": args})
    data = reply["error"]["data"]
    assert data["status"] == "denied" and "absolute" in reply["error"]["message"], reply
    rc, out = stack.office(SEAT, "petition", str(data["call_id"]), "--text",
                           "the nightly job needs uptime for its health report, once")
    assert rc == 0, out
    case_id = json.loads(out)["case_id"]
    judge = next(j for j in JUDGES if any(c["case_id"] == case_id for c in json.loads(stack.office(j, "docket")[1])))
    rc, out = stack.office(judge, "rule", case_id, "leave", "--reason", "fine")
    assert rc == 2 and "cannot lift" in out, out                       # a trial court has no lift power here
    rc, out = stack.office(judge, "rule", case_id, "refer", "--reason", "for the supreme bench")
    assert rc == 0, out
    store = Store(stack.db)
    (sup,) = [c for c in store.rows("cases") if c["parent_id"] == case_id]
    assert sup["court"] == "supreme" and sup["quorum"] == 2 and len(json.loads(sup["bench_json"])) == 3
    voters = json.loads(sup["bench_json"])
    rc, out = stack.office(voters[0], "rule", sup["case_id"], "leave", "--hash", "0" * 64, "--reason", "x")
    assert rc == 2 and "mismatch" in out, out                          # a vote binds to the exact request
    for v in voters[:2]:
        rc, out = stack.office(v, "rule", sup["case_id"], "leave", "--hash", sup["request_hash"], "--reason", "ok")
        assert rc == 0, out
    assert json.loads(out)["outcome"] == "allow"
    before = stack.upstream.count("host", "shell")
    rc, out = stack.office(SEAT, "call", "host_shell", "--args", json.dumps({"cmd": "id"}))
    assert rc != 0 and stack.upstream.count("host", "shell") == before, out       # other arguments: no
    rc, out = stack.office(SEAT, "call", "host_shell", "--args", json.dumps(args))
    assert rc == 0, out
    assert stack.upstream.count("host", "shell") == before + 1
    rc, out = stack.office(SEAT, "call", "host_shell", "--args", json.dumps(args))
    assert rc != 0 and stack.upstream.count("host", "shell") == before + 1, out   # consumed once
    row = [r for r in store.audit(SEAT) if r["verdict"] == "allow" and r["tool"] == "shell"][-1]
    assert row["autonomous"] == 1 and row["subject"] == f"supreme:{sup['case_id']}"
    assert set(row["approver"].split(",")) == set(voters[:2])
    names = [t["name"] for t in stack.raw(SEAT).call("tools/list", {})["result"]["tools"]]
    assert "host_shell" not in names
