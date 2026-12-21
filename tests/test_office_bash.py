"""office.bash: model-set timeout, detach and read later, cwd confined to the seat folder, logging, MCP surface.
SPEC section 2, invariant 11. Runs real bash subprocesses (local only, short)."""
import json
import os
import time

import pytest


@pytest.fixture(autouse=True)
def clean_home(tmp_path_factory, monkeypatch):
    """`bash -lc` reads ~/.profile; point HOME at an empty dir so a developer profile can't print into results."""
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))


@pytest.fixture
def seat(tmp_path):
    root = tmp_path / "seat"
    for d in ("workspace", "scratch", "memory", "home"):
        (root / d).mkdir(parents=True)
    return root


# ---- timeout ------------------------------------------------------------------------------------------------------- #
def test_model_set_timeout_kills_command(seat):
    from office_bash.runtime import run_bash
    t0 = time.monotonic()
    r = run_bash("echo start; sleep 30; echo never", seat_root=seat, timeout_s=1)
    assert time.monotonic() - t0 < 10
    assert r.killed and r.exit_code is None
    assert "start" in r.text and "never" not in r.text
    assert "[killed after 1s timeout]" in r.text


def test_timeout_kills_the_whole_process_group(seat):
    from office_bash.runtime import run_bash
    marker = seat / "workspace" / "child.txt"
    run_bash(f"(sleep 3; echo alive > {marker}) & sleep 30", seat_root=seat, timeout_s=1)
    time.sleep(4)
    assert not marker.exists()


def test_timeout_longer_than_default_is_honoured(seat):
    from office_bash.runtime import run_bash
    r = run_bash("sleep 2; echo done", seat_root=seat, timeout_s=10, default_timeout_s=1)
    assert not r.killed and r.exit_code == 0 and "done" in r.text


def test_default_timeout_applies_when_model_sets_none(seat):
    from office_bash.runtime import run_bash
    r = run_bash("sleep 30", seat_root=seat, default_timeout_s=1)
    assert r.killed


@pytest.mark.parametrize("bad", [0, -5, 86401, "soon", 1.5e9])
def test_invalid_timeout_runs_nothing(seat, bad):
    from office_bash.runtime import BashError, run_bash
    marker = seat / "workspace" / "ran.txt"
    with pytest.raises(BashError):
        run_bash(f"touch {marker}", seat_root=seat, timeout_s=bad)
    assert not marker.exists()


def test_exit_code_and_trailer(seat):
    from office_bash.runtime import run_bash
    r = run_bash("echo out; echo err >&2; exit 3", seat_root=seat, timeout_s=10)
    assert r.exit_code == 3 and not r.killed
    assert "out" in r.text and "err" in r.text and "[exit 3," in r.text


def test_long_output_truncated_in_middle_full_copy_on_disk(seat):
    from office_bash.runtime import run_bash
    r = run_bash("python3 -c \"print('A'*5000 + 'MIDDLE' + 'Z'*5000)\"", seat_root=seat, timeout_s=20, max_chars=1000)
    assert len(r.text) < 1500 and "truncated" in r.text and "MIDDLE" not in r.text
    assert "MIDDLE" in r.output_path.read_text()


# ---- detach -------------------------------------------------------------------------------------------------------- #
def test_detached_job_survives_and_can_be_read_later(seat):
    from office_bash.runtime import run_bash
    t0 = time.monotonic()
    r = run_bash("nohup sh -c 'sleep 2; echo job-finished' > job.log 2>&1 &", seat_root=seat, timeout_s=5)
    assert time.monotonic() - t0 < 4 and not r.killed and r.exit_code == 0
    deadline = time.monotonic() + 15
    out = ""
    while time.monotonic() < deadline:
        out = run_bash("cat job.log", seat_root=seat, timeout_s=5).text
        if "job-finished" in out:
            break
        time.sleep(0.5)
    assert "job-finished" in out


def test_tool_description_tells_model_how_to_detach(seat):
    from office_bash.server import Server
    srv = Server(seat_root=seat)
    tools = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    assert "nohup" in tools[0]["description"]


# ---- cwd confinement ----------------------------------------------------------------------------------------------- #
def test_default_cwd_is_seat_workspace(seat):
    from office_bash.runtime import run_bash
    r = run_bash("pwd -P", seat_root=seat, timeout_s=5)
    assert r.text.splitlines()[0] == os.path.realpath(seat / "workspace")


def test_default_cwd_is_seat_root_without_workspace(tmp_path):
    from office_bash.runtime import run_bash
    root = tmp_path / "bare"
    root.mkdir()
    r = run_bash("pwd -P", seat_root=root, timeout_s=5)
    assert r.text.splitlines()[0] == os.path.realpath(root)


def test_cwd_inside_seat_allowed(seat):
    from office_bash.runtime import run_bash
    r = run_bash("pwd -P", seat_root=seat, cwd="memory", timeout_s=5)
    assert r.text.splitlines()[0] == os.path.realpath(seat / "memory")


@pytest.mark.parametrize("cwd", ["/", "..", "../..", "/etc", "workspace/../../", "missing-dir"])
def test_cwd_outside_seat_rejected_before_running(seat, cwd):
    from office_bash.runtime import BashError, run_bash
    marker = seat.parent / "escaped.txt"
    with pytest.raises(BashError):
        run_bash(f"touch {marker}", seat_root=seat, cwd=cwd, timeout_s=5)
    assert not marker.exists()


def test_cwd_symlink_escape_rejected(seat, tmp_path):
    from office_bash.runtime import BashError, run_bash
    outside = tmp_path / "outside"
    outside.mkdir()
    (seat / "workspace" / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(BashError):
        run_bash("pwd", seat_root=seat, cwd="workspace/link", timeout_s=5)


# ---- env and log --------------------------------------------------------------------------------------------------- #
def test_secrets_filtered_from_command_env(seat, monkeypatch):
    from office_bash.runtime import run_bash
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OFFICE_SEAT_JWT", "eyJ.test")
    monkeypatch.setenv("HARMLESS_VALUE", "visible")
    r = run_bash("env", seat_root=seat, timeout_s=5)
    assert "sk-test" not in r.text and "eyJ.test" not in r.text and "visible" in r.text


def test_every_command_logged(seat, tmp_path):
    from office_bash.runtime import run_bash
    log_dir = tmp_path / "log"
    run_bash("echo one", seat_root=seat, timeout_s=5, log_dir=log_dir)
    run_bash("sleep 5", seat_root=seat, timeout_s=1, log_dir=log_dir)
    lines = [json.loads(x) for x in (log_dir / "commands.jsonl").read_text().splitlines()]
    assert [x["command"] for x in lines] == ["echo one", "sleep 5"]
    assert lines[0]["exit_code"] == 0 and lines[1]["killed"] is True
    for x in lines:
        assert {"ts", "command", "cwd", "timeout_s", "exit_code", "killed", "duration_s", "output_path"} <= set(x)


# ---- MCP surface --------------------------------------------------------------------------------------------------- #
def test_mcp_lists_exactly_one_bash_tool(seat):
    from office_bash.server import Server
    srv = Server(seat_root=seat)
    init = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
    assert init["result"]["serverInfo"]["name"] == "office"
    assert "tools" in init["result"]["capabilities"]
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    tools = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
    assert [t["name"] for t in tools] == ["bash"]
    props = tools[0]["inputSchema"]["properties"]
    assert set(props) == {"command", "timeout_s", "cwd"}
    assert tools[0]["inputSchema"]["required"] == ["command"]


def test_mcp_call_honours_timeout_and_reports_error(seat):
    from office_bash.server import Server
    srv = Server(seat_root=seat)
    r = srv.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "bash", "arguments": {"command": "sleep 30", "timeout_s": 1}}})["result"]
    assert r["isError"] is True and "killed after 1s timeout" in r["content"][0]["text"]
    ok = srv.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                     "params": {"name": "bash", "arguments": {"command": "echo hi"}}})["result"]
    assert ok["isError"] is False and "hi" in ok["content"][0]["text"]


def test_mcp_bad_cwd_is_tool_error_not_run(seat):
    from office_bash.server import Server
    srv = Server(seat_root=seat)
    r = srv.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "bash", "arguments": {"command": "true", "cwd": "/"}}})["result"]
    assert r["isError"] is True


def test_mcp_unknown_tool_and_method(seat):
    from office_bash.server import Server
    srv = Server(seat_root=seat)
    e1 = srv.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "edit", "arguments": {}}})
    assert e1["error"]["code"] == -32602
    e2 = srv.handle({"jsonrpc": "2.0", "id": 7, "method": "resources/list"})
    assert e2["error"]["code"] == -32601


# ---- office CLI: the client side of a held call (SPEC section 2, `call_until_settled`) ---------------------------- #
class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def pending(aid="a1"):
    # the shape agentgateway v1.8.1 returns (tests/test_live_agentgateway.py): -32603, data = the gate's mcp_error
    return {"error": {"code": -32603, "message": "approval pending",
                      "data": {"status": "pending", "gate_code": -32001, "approval_id": aid, "request_hash": "h"}}}


def test_cli_resubmits_identical_call_until_allowed():
    from office_bash.cli import call_until_settled
    sent = []
    replies = [pending(), pending(), {"result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}]

    def send(tool, args):
        sent.append((tool, json.dumps(args, sort_keys=True)))
        return replies.pop(0)

    clk = FakeClock()
    rc = call_until_settled(send, "chat_send_message", {"channel": "#lab", "text": "hi"},
                            wait_s=60, poll_s=5, sleep=clk.sleep, clock=clk)
    assert rc == 0
    assert len(sent) == 3 and len(set(sent)) == 1      # byte-identical arguments on every submission


def test_cli_still_pending_when_wait_runs_out():
    from office_bash.cli import call_until_settled
    clk = FakeClock()
    rc = call_until_settled(lambda t, a: pending(), "x", {}, wait_s=12, poll_s=5, sleep=clk.sleep, clock=clk)
    assert rc == 3 and clk.t <= 15


def test_cli_no_wait_returns_pending_immediately():
    from office_bash.cli import call_until_settled
    calls = []
    clk = FakeClock()
    rc = call_until_settled(lambda t, a: calls.append(1) or pending(), "x", {}, wait_s=0, poll_s=5,
                            sleep=clk.sleep, clock=clk)
    assert rc == 3 and len(calls) == 1 and clk.t == 0


def test_cli_denied_and_tool_error_and_transport_failure():
    from office_bash.cli import call_until_settled
    clk = FakeClock()
    denied = {"error": {"code": -32603, "message": "tool not allowed", "data": {"status": "denied", "gate_code": -32003}}}
    assert call_until_settled(lambda t, a: denied, "x", {}, wait_s=60, poll_s=5, sleep=clk.sleep, clock=clk) == 2
    gate_down = {"error": {"code": -32603, "message": "guardrail check failed"}}        # failClosed, no data
    assert call_until_settled(lambda t, a: gate_down, "x", {}, wait_s=60, poll_s=5, sleep=clk.sleep, clock=clk) == 2
    tool_err = {"result": {"content": [{"type": "text", "text": "boom"}], "isError": True}}
    assert call_until_settled(lambda t, a: tool_err, "x", {}, wait_s=60, poll_s=5, sleep=clk.sleep, clock=clk) == 1

    def down(t, a):
        raise ConnectionRefusedError("gateway down")

    assert call_until_settled(down, "x", {}, wait_s=60, poll_s=5, sleep=clk.sleep, clock=clk) == 4
    garbage = lambda t, a: {"weird": True}
    assert call_until_settled(garbage, "x", {}, wait_s=60, poll_s=5, sleep=clk.sleep, clock=clk) == 4


# ---- adversarial review regressions (21 Dec 2026) ----------------------------------------------------------------- #
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def _run_isolated(code: str, *args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    """Run a scenario in a child interpreter so a hang fails the test instead of wedging pytest."""
    env = dict(os.environ, PYTHONPATH=str(REPO))
    try:
        return subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True,
                              timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pytest.fail("office.bash hung")


def test_fifo_planted_as_command_log_does_not_hang(seat):
    log = seat / "scratch" / "office-bash"
    log.mkdir(parents=True)
    os.mkfifo(log / "commands.jsonl")
    p = _run_isolated("import sys; from pathlib import Path; from office_bash.runtime import run_bash\n"
                      "r = run_bash('echo hi', seat_root=Path(sys.argv[1]), timeout_s=5); print(repr(r.text))",
                      str(seat))
    assert p.returncode == 0, p.stderr
    assert "hi" in p.stdout and "command log not written" in p.stdout


@pytest.mark.parametrize("swap", ["mkfifo \"$p\"", "ln -s /dev/zero \"$p\""])
def test_command_replacing_its_output_file_cannot_hang_or_flood_read_back(seat, swap):
    cmd = f'echo before; p=$(readlink /proc/$$/fd/1); rm -f "$p"; {swap}; echo after'
    p = _run_isolated("import sys; from pathlib import Path; from office_bash.runtime import run_bash\n"
                      "r = run_bash(sys.argv[2], seat_root=Path(sys.argv[1]), timeout_s=5)\n"
                      "print(len(r.text)); print(r.text)", str(seat), cmd)
    assert p.returncode == 0, p.stderr
    assert int(p.stdout.splitlines()[0]) < 50_000
    assert "before" in p.stdout and "after" in p.stdout


def test_read_back_is_bounded_by_the_cap(tmp_path, monkeypatch):
    from office_bash import runtime
    monkeypatch.setattr(runtime, "READ_CAP", 1000)
    path = tmp_path / "out.txt"
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.write(fd, b"H" * 600 + b"MIDDLE" + b"T" * 600)
        text = runtime._read_back(fd, path)
    finally:
        os.close(fd)
    assert "MIDDLE" not in text and text.startswith("H" * 500) and text.endswith("T" * 500)


def test_symlinked_workspace_cannot_become_the_default_cwd(tmp_path):
    from office_bash.runtime import BashError, run_bash
    root = tmp_path / "seat"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "workspace").symlink_to(outside, target_is_directory=True)
    with pytest.raises(BashError):
        run_bash("touch ran.txt", seat_root=root, timeout_s=5)
    assert not (outside / "ran.txt").exists()


@pytest.mark.parametrize("cwd", ["workspace/link", "workspace/link/sub"])
def test_symlink_on_the_way_runs_nothing(seat, tmp_path, cwd):
    from office_bash.runtime import BashError, run_bash
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    (seat / "workspace" / "link").symlink_to(outside, target_is_directory=True)
    marker = tmp_path / "ran.txt"
    with pytest.raises(BashError):
        run_bash(f"touch {marker}", seat_root=seat, cwd=cwd, timeout_s=5)
    assert not marker.exists()


def test_unwritable_log_dir_still_runs_and_says_so(seat, tmp_path):
    from office_bash.runtime import run_bash
    not_a_dir = tmp_path / "file"
    not_a_dir.write_text("x")
    r = run_bash("echo still-ran", seat_root=seat, timeout_s=5, log_dir=not_a_dir)
    assert r.exit_code == 0 and "still-ran" in r.text
    assert "could not write" in r.text and "command log not written" in r.text
    r.output_path.unlink()


class _FakeClock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t


def _fake_http(clock, content_type, chunk):
    """http.client stand-ins: a gateway that keeps trickling bytes and never finishes its answer."""
    calls = {"reads": 0}

    class Sock:
        def settimeout(self, t):
            assert t > 0

        def fileno(self):
            return 3

    class Resp:
        status = 200

        def getheader(self, name, default=None):
            return {"Content-Type": content_type}.get(name, default)

        def readline(self, n=-1):
            calls["reads"] += 1
            clock.t += 1
            return chunk if calls["reads"] <= 200 else b""   # a regression ends (and fails) instead of hanging

        def read(self, n=-1):
            return self.readline(n)

    class Conn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def connect(self):
            self.sock = Sock()

        def request(self, *a, **k):
            pass

        def getresponse(self):
            self.sock = None      # as http.client does when the reply closes the connection (HTTP/1.0)
            return Resp()

        def close(self):
            pass

    return Conn, calls


@pytest.mark.parametrize("content_type,chunk", [("text/event-stream", b": keep-alive\n"),
                                                 ("application/json", b" ")])
def test_cli_enforces_the_total_deadline_against_a_trickling_gateway(monkeypatch, content_type, chunk):
    from types import SimpleNamespace
    from office_bash import cli
    clock = _FakeClock()
    conn, calls = _fake_http(clock, content_type, chunk)
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=clock.monotonic, sleep=lambda s: None))
    monkeypatch.setattr(cli.http.client, "HTTPConnection", conn)
    gw = cli.Gateway("http://gateway.invalid/mcp", "jwt", deadline=clock.t + 30)
    with pytest.raises(cli.TransportError):
        gw._post({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert calls["reads"] <= 31


# ---- seat ceiling: no single call may hold the agent indefinitely ----------------------------------------------- #
def test_timeout_over_seat_ceiling_is_refused_and_nothing_runs(seat):
    from office_bash.runtime import BashError, run_bash
    marker = seat / "ran.txt"
    with pytest.raises(BashError) as e:
        run_bash(f"touch {marker}", seat_root=seat, timeout_s=901, max_timeout_s=900)
    assert "over this seat's limit" in str(e.value) and "nohup" in str(e.value)
    assert not marker.exists()


def test_timeout_at_ceiling_runs(seat):
    from office_bash.runtime import BashError, run_bash
    r = run_bash("echo ok", seat_root=seat, timeout_s=900, max_timeout_s=900)
    assert r.exit_code == 0 and "ok" in r.text


def test_server_rejects_default_over_ceiling(seat):
    from office_bash.runtime import BashError, run_bash
    from office_bash.server import Server
    with pytest.raises(BashError):
        Server(seat, default_timeout_s=1000, max_timeout_s=900)
