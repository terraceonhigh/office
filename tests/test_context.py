"""Context self-management: transcript parsing, the safe-cut rule (after T3 Code), seat request recording, the
`office context` CLI, office-launch resume flags, and the runner applying cut / reset / compact. Network-free:
synthetic transcripts only, and a fake `claude` / `codex` on PATH launched through the real office-launch."""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from runner import context as X
from runner.config import from_dict
from runner.run import Runner

ROOT = Path(__file__).resolve().parent.parent
LAUNCH = ROOT / "launchers" / "office-launch"
S1 = "a1111111-1111-4111-8111-11111111111b"
S2 = "22222222-2222-4222-8222-222222222222"
S3 = "33333333-3333-4333-8333-333333333333"


def u(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


class T:
    """A synthetic claude transcript: a parentUuid chain of user / assistant / attachment entries."""

    def __init__(self, sid=S1):
        self.sid, self.rows, self.n, self.head = sid, [], 0, None

    def add(self, typ, content=None, *, stop=None, msg_id=None, parent="head", usage=None, **extra):
        self.n += 1
        uid = u(self.n)
        e = {"type": typ, "uuid": uid, "parentUuid": self.head if parent == "head" else parent,
             "sessionId": self.sid, "isSidechain": False, **extra}
        if typ in ("user", "assistant"):
            m = {"role": typ, "content": content}
            if typ == "assistant":
                m.update(id=msg_id or f"msg_{self.n}", stop_reason=stop, model="m")
                if usage:
                    m["usage"] = usage
            e["message"] = m
        self.rows.append(e)
        self.head = uid
        return uid

    def prompt(self, text):
        return self.add("user", text)

    def say(self, text, **kw):
        return self.add("assistant", [{"type": "text", "text": text}], stop="end_turn", **kw)

    def call(self, *ids, msg_id=None, name="mcp__office__bash"):
        return self.add("assistant", [{"type": "tool_use", "id": i, "name": name, "input": {"command": "ls"}}
                                      for i in ids], stop="tool_use", msg_id=msg_id)

    def result(self, tid, text="ok"):
        return self.add("user", [{"type": "tool_result", "tool_use_id": tid, "content": text}],
                        toolUseResult={"stdout": text})

    def text(self):
        noise = [{"type": "queue-operation", "operation": "enqueue", "sessionId": self.sid},
                 {"type": "api-request", "id": "x", "sessionId": self.sid}]
        return "".join(json.dumps(r) + "\n" for r in noise + self.rows)

    def write(self, cfg: Path, project="-seat"):
        p = cfg / "projects" / project / f"{self.sid}.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.text())
        return p


def session_with_tools():
    t = T()
    t.prompt("do the task")
    t.add("attachment", attachment={"type": "x"})
    a1 = t.say("plan", usage={"input_tokens": 5, "cache_read_input_tokens": 1000, "cache_creation_input_tokens": 200,
                              "output_tokens": 10})
    c1 = t.call("toolu_1")
    r1 = t.result("toolu_1")
    a2 = t.say("done step one")
    c2 = t.call("toolu_2")                              # still open: the tail end of a live turn
    return t, dict(a1=a1, c1=c1, r1=r1, a2=a2, c2=c2)


def parse(t: T, tmp_path, live=False):
    p = tmp_path / "t.jsonl"
    p.write_text(t.text())
    return X.read_transcript(p, live=live)


# --- parsing and the safe-cut rule ----------------------------------------------------------------------------------

def test_safe_points_skip_open_tool_calls(tmp_path):
    t, ids = session_with_tools()
    safe = X.safe_cut_points(parse(t, tmp_path))
    assert safe == [ids["a1"], ids["r1"], ids["a2"]]
    assert ids["c1"] not in safe and ids["c2"] not in safe        # an assistant entry that calls a tool
    assert X.newest_cut_point(parse(t, tmp_path)) == ids["a2"]


def test_parallel_call_results_are_not_cut_points(tmp_path):
    t = T()
    t.prompt("go")
    t.call("toolu_a", "toolu_b", msg_id="msg_par")
    ra = t.result("toolu_a")
    rb = t.result("toolu_b")
    after = t.say("both done")
    safe = X.safe_cut_points(parse(t, tmp_path))
    assert ra not in safe and rb not in safe and safe == [after]


def test_points_before_a_compaction_are_gone(tmp_path):
    t = T()
    t.prompt("go")
    old = t.say("early")
    t.add("system", subtype="compact_boundary", parent=None, logicalParentUuid=old)
    t.add("user", "summary of earlier work", isCompactSummary=True)
    new = t.say("after compaction")
    entries = parse(t, tmp_path)
    assert X.safe_cut_points(entries) == [new]
    assert [x.role for x in X.turns(entries)] == ["compact", "summary", "assistant"]


def test_sidechain_and_unknown_entry_types_are_ignored(tmp_path):
    t = T()
    t.prompt("go")
    a = t.say("hi")
    t.rows.append({"type": "assistant", "uuid": u(99), "parentUuid": a, "isSidechain": True,
                   "message": {"id": "side", "content": [], "stop_reason": "end_turn"}})
    t.rows.append({"type": "some-future-type", "whatever": [1, 2, 3]})
    assert X.safe_cut_points(parse(t, tmp_path)) == [a]


@pytest.mark.parametrize("bad", ["not json\n", "[1, 2]\n", "42\n"])
def test_unrecognised_line_gives_up(tmp_path, bad):
    t, _ = session_with_tools()
    p = tmp_path / "t.jsonl"
    p.write_text(t.text() + bad + json.dumps({"type": "user"}) + "\n")
    with pytest.raises(X.Unavailable):
        X.read_transcript(p, live=True)


def test_partial_last_line_ok_only_when_live(tmp_path):
    t, ids = session_with_tools()
    p = tmp_path / "t.jsonl"
    p.write_text(t.text() + '{"type": "assist')
    assert X.safe_cut_points(X.read_transcript(p, live=True))[-1] == ids["a2"]
    with pytest.raises(X.Unavailable):
        X.read_transcript(p, live=False)


def test_broken_or_looping_chain_is_unavailable(tmp_path):
    t = T()
    t.prompt("go")
    t.add("assistant", [{"type": "text", "text": "x"}], stop="end_turn", parent=u(77))   # dangling parent
    with pytest.raises(X.Unavailable):
        X.safe_cut_points(parse(t, tmp_path))
    loop = T()
    loop.rows = [{"type": "user", "uuid": u(1), "parentUuid": u(2), "message": {"content": "a"}},
                 {"type": "assistant", "uuid": u(2), "parentUuid": u(1),
                  "message": {"content": [], "stop_reason": "end_turn"}}]
    with pytest.raises(X.Unavailable):
        X.turns(parse(loop, tmp_path))


def test_transcript_fifo_symlink_and_size_refused(tmp_path, monkeypatch):
    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    start = time.monotonic()
    with pytest.raises(X.Unavailable, match="not a regular file"):
        X.read_transcript(fifo)
    assert time.monotonic() - start < 2
    real = tmp_path / "real.jsonl"
    real.write_text(T().text())
    (tmp_path / "link.jsonl").symlink_to(real)
    with pytest.raises(X.Unavailable):
        X.read_transcript(tmp_path / "link.jsonl")
    monkeypatch.setattr(X, "MAX_TRANSCRIPT_BYTES", 10)
    with pytest.raises(X.Unavailable, match="larger"):
        X.read_transcript(real)


def test_turns_and_fill(tmp_path):
    t, ids = session_with_tools()
    entries = parse(t, tmp_path)
    rows = X.turns(entries)
    assert [r.id for r in rows if r.safe] == [ids["a1"], ids["r1"], ids["a2"]]
    assert all(r.role in ("user", "assistant") for r in rows)           # attachments hidden
    assert any("tool_use mcp__office__bash" in r.preview for r in rows)
    fill = X.context_fill(entries, env={"OFFICE_CONTEXT_WINDOW": "100000"})
    assert fill["used_tokens"] == 1215 and fill["window_tokens"] == 100000
    assert fill["compaction_point"] == 67000 and fill["advise_at"] == int(0.65 * 67000)
    assert X.context_fill(entries, env={"OFFICE_CONTEXT_WINDOW": "nan"})["window_tokens"] == X.DEFAULT_WINDOW_TOKENS


def test_find_transcript_rejects_non_uuid(tmp_path):
    t, _ = session_with_tools()
    t.write(tmp_path)
    assert X.find_transcript(tmp_path, S1).name == f"{S1}.jsonl"
    for bad in ("*", "../x", S1.upper(), f"{S1}/../x", ""):
        assert X.find_transcript(tmp_path, bad) is None


# --- the request file ---------------------------------------------------------------------------------------------

def test_request_roundtrip_and_consumed(tmp_path):
    X.write_request(tmp_path, "cut", u(3), "keep the plan\x00 in mind\x1b[31m")
    req, bad = X.take_request(tmp_path)
    assert bad is None and req["action"] == "cut" and req["at"] == u(3)
    assert req["note"] == "keep the plan in mind[31m"                    # NUL and ESC removed
    assert X.take_request(tmp_path) == (None, None)                      # consumed


@pytest.mark.parametrize("action,at,note", [
    ("cut", None, ""), ("cut", "not-a-uuid", ""), ("cut", S1.upper(), ""), ("cut", f"--{S1[2:]}", ""),
    ("reset", u(1), ""), ("rm -rf", None, ""), ("compact", None, "x" * (X.MAX_NOTE_CHARS + 1)),
])
def test_bad_requests_not_recorded(tmp_path, action, at, note):
    with pytest.raises(X.RequestError):
        X.write_request(tmp_path, action, at, note)
    assert not (tmp_path / X.CTX_DIR / X.REQUEST_NAME).exists()


@pytest.mark.parametrize("raw", [
    b'{"version": 1, "action": "reset", "action": "cut", "at": null}',          # duplicate key
    b'{"version": 1, "action": "reset", "note": NaN}',
    b'{"version": 1, "action": "reset", "extra": 1}',
    b'{"version": 2, "action": "reset"}',
    b'["reset"]', b"\xff\xfe", b"", b"[" * 100000,
])
def test_forged_request_file_refused(tmp_path, raw):
    d = X.ctx_dir(tmp_path)
    (d / X.REQUEST_NAME).write_bytes(raw)
    req, bad = X.take_request(tmp_path)
    assert req is None and bad and not (d / X.REQUEST_NAME).exists()


def test_request_file_fifo_symlink_huge_refused(tmp_path):
    d = X.ctx_dir(tmp_path)
    p = d / X.REQUEST_NAME
    os.mkfifo(p)
    start = time.monotonic()
    assert X.take_request(tmp_path)[0] is None and time.monotonic() - start < 2 and not p.exists()
    secret = tmp_path / "elsewhere.json"
    secret.write_text(json.dumps({"version": 1, "action": "reset"}))
    p.symlink_to(secret)
    req, bad = X.take_request(tmp_path)
    assert req is None and "refused" in bad and secret.exists() and not os.path.lexists(p)
    p.write_bytes(b" " * (X.MAX_REQUEST_BYTES + 1))
    assert X.take_request(tmp_path)[0] is None


def test_ctx_dir_symlink_out_of_seat_refused(tmp_path):
    seat, out = tmp_path / "seat", tmp_path / "out"
    (seat / "scratch").mkdir(parents=True)
    out.mkdir()
    (seat / X.CTX_DIR).symlink_to(out)
    with pytest.raises(X.RequestError):
        X.write_request(seat, "reset")
    X.write_session(seat, {"harness": "claude"})
    assert list(out.iterdir()) == []


# --- the `office context` CLI ----------------------------------------------------------------------------------------

def office(*args, env_extra=None):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT), "HOME": "/nonexistent",
           **(env_extra or {})}
    return subprocess.run([sys.executable, "-m", "office_bash.cli", "context", *args], env=env, capture_output=True,
                          text=True, timeout=60, stdin=subprocess.DEVNULL, cwd=ROOT)


@pytest.fixture
def seat_with_session(tmp_path):
    seat, cfg = tmp_path / "seat", tmp_path / "cfg"
    seat.mkdir()
    t, ids = session_with_tools()
    t.write(cfg)
    X.write_session(seat, {"harness": "claude", "session_id": S1, "config_dir": str(cfg)})
    return seat, ids


def test_cli_list_shows_turns_safe_marks_and_fill(seat_with_session):
    seat, ids = seat_with_session
    p = office("list", "--seat-root", str(seat))
    assert p.returncode == 0, p.stderr
    assert f"session {S1}" in p.stdout and "~1215 tokens" in p.stdout
    assert f"{ids['a2']} * assistant" in p.stdout and f"{ids['c2']}   assistant" in p.stdout
    j = json.loads(office("list", "--json", "--seat-root", str(seat)).stdout)
    assert [x["id"] for x in j["turns"] if x["safe"]] == [ids["a1"], ids["r1"], ids["a2"]]


def test_cli_cut_records_only_a_safe_point(seat_with_session):
    seat, ids = seat_with_session
    p = office("cut", "--at", ids["c2"], "--note", "x", "--seat-root", str(seat))
    assert p.returncode == 1 and "not a safe cut point" in p.stderr
    assert not (seat / X.CTX_DIR / X.REQUEST_NAME).exists()
    p = office("cut", "--at", ids["r1"], "--note", "tests pass; next: docs", "--seat-root", str(seat))
    assert p.returncode == 0 and "end your turn" in p.stdout
    req = json.loads((seat / X.CTX_DIR / X.REQUEST_NAME).read_text())
    assert (req["action"], req["at"], req["note"]) == ("cut", ids["r1"], "tests pass; next: docs")


def test_cli_not_available_for_codex_and_reset_still_records(tmp_path):
    X.write_session(tmp_path, {"harness": "codex", "session_id": None})
    p = office("list", "--seat-root", str(tmp_path))
    assert p.returncode == 1 and "not available" in p.stdout and "reset" in p.stdout
    assert office("cut", "--at", u(1), "--seat-root", str(tmp_path)).returncode == 1
    assert office("reset", "--note", "fresh start", "--seat-root", str(tmp_path)).returncode == 0
    assert office("compact", "--seat-root", str(tmp_path)).returncode == 0     # latest request wins
    assert json.loads((tmp_path / X.CTX_DIR / X.REQUEST_NAME).read_text())["action"] == "compact"


def test_cli_context_needs_no_gateway_or_jwt(tmp_path):
    p = office("list", "--seat-root", str(tmp_path), env_extra={"OFFICE_SEAT_JWT_FILE": "/nonexistent"})
    assert p.returncode == 1 and "not available" in p.stdout                   # not exit 4 (gateway)


# --- office-launch resume flags --------------------------------------------------------------------------------------

def launch_argv(engine, **extra):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "OFFICE_ENGINE": engine, "OFFICE_MODEL": "m",
           "OFFICE_SEAT_ROOT": "/seat", **extra}
    return subprocess.run(["sh", str(LAUNCH), "argv"], env=env, capture_output=True, text=True, timeout=30,
                          stdin=subprocess.DEVNULL)


def test_launch_resume_fork_at():
    p = launch_argv("claude", OFFICE_RESUME=S1, OFFICE_FORK="1", OFFICE_RESUME_AT=u(4))
    a = json.loads(p.stdout)
    assert a[a.index("--resume") + 1] == S1 and "--fork-session" in a and a[a.index("--resume-session-at") + 1] == u(4)
    assert "--resume" not in json.loads(launch_argv("claude").stdout)


@pytest.mark.parametrize("engine,extra", [
    ("claude", {"OFFICE_RESUME": "--help"}), ("claude", {"OFFICE_RESUME": S1.upper()}),
    ("claude", {"OFFICE_RESUME": S1 + "0"}), ("claude", {"OFFICE_RESUME": "a" * 36}),
    ("claude", {"OFFICE_RESUME": S1, "OFFICE_RESUME_AT": "x; rm -rf /"}),
    ("claude", {"OFFICE_RESUME_AT": u(4)}), ("claude", {"OFFICE_FORK": "1"}),
    ("claude", {"OFFICE_RESUME": S1, "OFFICE_FORK": "yes"}),
    ("codex", {"OFFICE_RESUME": S1}), ("opencode", {"OFFICE_RESUME": S1}),
])
def test_launch_resume_fails_closed(engine, extra):
    p = launch_argv(engine, **extra)
    assert p.returncode == 2 and p.stdout == ""


# --- the runner applies requests after the turn ends -----------------------------------------------------------------

FAKE = r"""#!/usr/bin/env python3
import json, os, sys
d = os.environ["FAKE_DIR"]
name = os.path.basename(sys.argv[0]); a = sys.argv[1:]
log = os.path.join(d, "launches.jsonl")
n = sum(1 for _ in open(log)) if os.path.exists(log) else 0
with open(log, "a") as f:
    f.write(json.dumps({"harness": name, "argv": a, "prompt": a[-1]}) + "\n")
steps = json.load(open(os.path.join(d, "steps.json")))
step = steps[min(n, len(steps) - 1)]
for rel, body in step.get("write", {}).items():
    os.makedirs(os.path.dirname(rel), exist_ok=True)
    open(rel, "w").write(body)
for ev in step.get("events", []):
    print(json.dumps(ev), flush=True)
sys.exit(step.get("exit", 0))
"""


def claude_ok(sid):
    return [{"type": "system", "subtype": "init", "session_id": sid},
            {"type": "result", "subtype": "success", "is_error": False, "result": "done", "session_id": sid}]


CODEX_OK = [{"type": "thread.started"}, {"type": "turn.completed"}]
REQ = str(X.CTX_DIR / X.REQUEST_NAME)


def req(action, at=None, note=""):
    return json.dumps({"version": 1, "action": action, "at": at, "note": note})


@pytest.fixture
def rig(tmp_path):
    b, fake, seat, cfg = (tmp_path / n for n in ("bin", "fake", "seat", "cfg"))
    for x in (b, fake, seat, cfg):
        x.mkdir()
    for n in ("claude", "codex"):
        (b / n).write_text(FAKE)
        (b / n).chmod(0o755)
    (seat / "handover.md").write_text("HANDOVER: step one done")
    env = {"PATH": f"{b}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(tmp_path), "OFFICE_SEAT_ROOT": "/seat",
           "FAKE_DIR": str(fake), "CLAUDE_CONFIG_DIR": str(cfg),
           "OFFICE_RESUME": S3, "OFFICE_FORK": "1"}                 # planted in the inherited env: must be dropped

    class R:
        pass

    r = R()
    r.seat, r.cfg, r.lines = seat, cfg, []
    r.steps = lambda *s: (fake / "steps.json").write_text(json.dumps(list(s)))
    r.launches = lambda: [json.loads(x) for x in (fake / "launches.jsonl").read_text().splitlines()]

    def runner(harness="claude", **kw):
        eng = from_dict({"engines": [{"harness": harness, "model": "m", "auth": "none"}]})
        return Runner(eng, seat, env=env, sleep=lambda s: None, announce=r.lines.append, liveness_s=20, **kw)

    r.runner = runner
    return r


def flags(launch):
    a = launch["argv"]
    return {"resume": a[a.index("--resume") + 1] if "--resume" in a else None, "fork": "--fork-session" in a,
            "at": a[a.index("--resume-session-at") + 1] if "--resume-session-at" in a else None}


def test_runner_cut_forks_at_the_safe_point(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["r1"], "tests pass\x00; next: docs")}},
              {"events": claude_ok(S2)})
    res = rig.runner().run("do the task")
    assert res.status == "ok", res.as_dict()
    first, second = rig.launches()
    assert flags(first) == {"resume": None, "fork": False, "at": None}          # planted env did not leak
    assert flags(second) == {"resume": S1, "fork": True, "at": ids["r1"]}
    assert second["prompt"].startswith("Context, not a new instruction") and "tests pass; next: docs" in second["prompt"]
    assert "\x00" not in second["prompt"]
    assert any("context cut" in x for x in rig.lines)
    info = json.loads((rig.seat / X.CTX_DIR / X.SESSION_NAME).read_text())
    assert info["session_id"] == S2 and info["harness"] == "claude"


def test_runner_refuses_unsafe_or_forged_cut_and_resumes_unchanged(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["c2"])}},       # open tool call there
              {"events": claude_ok(S1), "write": {REQ: req("cut", u(4242))}},         # not in the session
              {"events": claude_ok(S1), "write": {REQ: '{"version": 1, "action": "cut", "at": "../../etc"}'}},
              {"events": claude_ok(S1)})
    assert rig.runner().run("do the task").status == "ok"
    ls = rig.launches()
    assert len(ls) == 4
    for x in ls[1:]:
        assert flags(x) == {"resume": S1, "fork": False, "at": None} and "was not applied" in x["prompt"]


def test_runner_reset_starts_fresh_from_handover(rig):
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("reset", note="start over at step two")}},
              {"events": claude_ok(S2)})
    assert rig.runner().run("do the task").status == "ok"
    second = rig.launches()[1]
    assert flags(second)["resume"] is None
    assert "HANDOVER: step one done" in second["prompt"] and "start over at step two" in second["prompt"]
    assert second["prompt"].rstrip().endswith("do the task")


def test_runner_compact_forks_compacts_then_continues_on_the_fork(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("compact", note="keep the\nfile list")}},
              {"events": claude_ok(S2)},                                    # the /compact run on the fork
              {"events": claude_ok(S2)})
    res = rig.runner().run("do the task")
    assert res.status == "ok"
    _, compact, cont = rig.launches()
    assert flags(compact) == {"resume": S1, "fork": True, "at": ids["a2"]}       # newest safe point
    assert compact["prompt"].startswith("/compact ") and "keep the file list" in compact["prompt"]
    assert flags(cont) == {"resume": S2, "fork": False, "at": None} and "compacted" in cont["prompt"]


def test_runner_compact_failure_falls_back_to_reset(rig):
    t, _ = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("compact")}},
              {"events": [{"type": "result", "subtype": "error_during_execution", "is_error": True}], "exit": 1},
              {"events": claude_ok(S3)})
    assert rig.runner().run("do the task").status == "ok"
    assert flags(rig.launches()[2])["resume"] is None and "HANDOVER" in rig.launches()[2]["prompt"]


def test_runner_unreadable_transcript_falls_back_to_reset(rig):
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", u(3))}}, {"events": claude_ok(S2)})
    assert rig.runner().run("do the task").status == "ok"                      # no transcript written
    assert flags(rig.launches()[1])["resume"] is None and "HANDOVER" in rig.launches()[1]["prompt"]


def test_runner_codex_any_request_is_a_reset(rig):
    rig.steps({"events": CODEX_OK, "write": {REQ: req("cut", u(3), "n")}}, {"events": CODEX_OK})
    assert rig.runner("codex").run("do the task").status == "ok"
    second = rig.launches()[1]
    assert "--resume" not in second["argv"] and "HANDOVER" in second["prompt"] and "not available on codex" in second["prompt"]


def test_runner_caps_context_ops_per_job(rig):
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("reset")}})
    res = rig.runner(ctx_max_ops=2).run("do the task")
    assert res.status == "ok" and len(rig.launches()) == 3
    assert any("ignored" in x for x in rig.lines)


def test_runner_drops_stale_request_at_job_start(rig):
    X.write_request(rig.seat, "reset")
    rig.steps({"events": claude_ok(S1)})
    assert rig.runner().run("do the task").status == "ok" and len(rig.launches()) == 1


def test_runner_ignores_non_uuid_session_ids(rig):
    rig.steps({"events": [{"type": "system", "subtype": "init", "session_id": "../../x"},
                          {"type": "result", "subtype": "success", "is_error": False}],
               "write": {REQ: req("cut", u(1))}},
              {"events": claude_ok(S2)})
    assert rig.runner().run("do the task").status == "ok"
    assert flags(rig.launches()[1])["resume"] is None                         # no session: reset


def test_symlinked_folder_is_never_followed_for_read_or_delete(tmp_path):
    seat, out = tmp_path / "seat", tmp_path / "out"
    seat.mkdir()
    (out / "office-context").mkdir(parents=True)
    victim = out / "office-context" / X.REQUEST_NAME
    victim.write_text(req("reset"))
    (seat / "scratch").symlink_to(out)                          # the parent, not the context folder itself
    assert X.take_request(seat) == (None, None)
    X.clear_request(seat)
    assert victim.exists()
    with pytest.raises(X.Unavailable):
        X.read_session(seat)


def test_lone_surrogate_note_cannot_break_the_launch(rig):
    rig.steps({"events": claude_ok(S1),
               "write": {REQ: '{"version": 1, "action": "reset", "note": "a\\ud800b\\u2028c"}'}},
              {"events": claude_ok(S2)})
    res = rig.runner().run("do the task")
    assert res.status == "ok" and len(rig.launches()) == 2
    assert "ab\nc" in rig.launches()[1]["prompt"]


def test_huge_note_file_is_refused_not_applied(rig):
    t, _ = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("reset", note="x" * 50000)}}, {"events": claude_ok(S1)})
    assert rig.runner().run("do the task").status == "ok"
    second = rig.launches()[1]
    assert flags(second)["resume"] == S1 and "was not applied" in second["prompt"] and len(second["prompt"]) < 2000


def test_failed_cut_resume_falls_back_to_reset(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["a1"])}},
              {"events": [{"type": "result", "subtype": "error_during_execution", "is_error": True,
                           "result": "No message found with message.uuid"}], "exit": 1},
              {"events": claude_ok(S3)})
    assert rig.runner().run("do the task").status == "ok"
    third = rig.launches()[2]
    assert flags(third)["resume"] is None and "HANDOVER" in third["prompt"]
    assert any("context resume failed" in x for x in rig.lines)


def test_unremovable_request_is_ignored_not_looped(rig):
    (rig.seat / X.CTX_DIR / X.REQUEST_NAME).mkdir(parents=True)          # a directory: cannot be unlinked
    rig.steps({"events": claude_ok(S1)})
    assert rig.runner().run("do the task").status == "ok"
    assert len(rig.launches()) == 1 and any("could not be removed" in x for x in rig.lines)


def test_list_survives_surrogates_and_escapes_in_previews(tmp_path):
    seat, cfg = tmp_path / "seat", tmp_path / "cfg"
    seat.mkdir()
    t = T()
    t.prompt("go \x1b[2J now")
    t.add("assistant", [{"type": "tool_use", "id": "toolu_x", "name": "bash", "input": {"command": "echo \ud800\x00"}}],
          stop="tool_use")
    t.result("toolu_x")
    p = cfg / "projects" / "-seat" / f"{S1}.jsonl"
    p.parent.mkdir(parents=True)
    p.write_text(t.text(), encoding="utf-8", errors="surrogatepass")
    X.write_session(seat, {"harness": "claude", "session_id": S1, "config_dir": str(cfg)})
    r = office("list", "--seat-root", str(seat), env_extra={"PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, r.stderr
    assert "\x1b" not in r.stdout and "\x00" not in r.stdout and "tool_use bash" in r.stdout


def test_sub_login_session_points_at_the_seat_home(rig):
    rig.steps({"events": claude_ok(S1)})
    eng = from_dict({"engines": [{"harness": "claude", "model": "m", "auth": "sub:claude-x"}]})
    env = {"PATH": f"{rig.seat.parent / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
           "FAKE_DIR": str(rig.seat.parent / "fake"), "OFFICE_SEAT_ROOT": "/seat", "HOME": str(rig.seat.parent)}
    assert Runner(eng, rig.seat, env=env, sleep=lambda s: None, liveness_s=20).run("do the task").status == "ok"
    info = json.loads((rig.seat / X.CTX_DIR / X.SESSION_NAME).read_text())
    assert info["config_dir"] == str(rig.seat / "home" / "claude-x") and info["session_id"] == S1


# --- orphan forks: only the runner's own unconfirmed forks, only when superseded -----------------------------------

def claude_overloaded(sid):
    return [{"type": "system", "subtype": "init", "session_id": sid},
            {"type": "result", "subtype": "success", "is_error": True, "session_id": sid,
             "result": "API Error: 529 {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}"}]


def transcripts(cfg, *sids):
    paths = {}
    for s in sids:
        t = T(s)
        t.prompt("x")
        t.say("y")
        paths[s] = t.write(cfg)
    return paths


def test_retried_cut_removes_only_the_orphan_fork(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    p = transcripts(rig.cfg, S2, S3)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["r1"])}},
              {"events": claude_overloaded(S2)},                 # the fork launch fails retryably: S2 is orphaned
              {"events": claude_ok(S3)})                         # the retried fork launch
    assert rig.runner().run("do the task").status == "ok"
    ls = rig.launches()
    assert [flags(x) for x in ls[1:]] == [{"resume": S1, "fork": True, "at": ids["r1"]}] * 2
    assert not p[S2].exists() and p[S3].exists() and (rig.cfg / "projects" / "-seat" / f"{S1}.jsonl").exists()
    assert X.read_forks(rig.seat) == [] and any(f"removed orphan fork {S2}" in x for x in rig.lines)


def test_failed_compact_fork_is_removed_on_the_reset(rig):
    t, _ = session_with_tools()
    t.write(rig.cfg)
    p = transcripts(rig.cfg, S2, S3)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("compact")}},
              {"events": [{"type": "system", "subtype": "init", "session_id": S2},
                          {"type": "result", "subtype": "error_during_execution", "is_error": True}], "exit": 1},
              {"events": claude_ok(S3)})
    assert rig.runner().run("do the task").status == "ok"
    assert not p[S2].exists() and p[S3].exists() and (rig.cfg / "projects" / "-seat" / f"{S1}.jsonl").exists()


def test_the_fork_a_job_ends_on_is_kept(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    p = transcripts(rig.cfg, S2, S3)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["r1"])}},
              {"events": claude_overloaded(S2)}, {"events": claude_overloaded(S3)})
    res = rig.runner(retry_max=1).run("do the task")
    assert res.status == "exhausted"
    assert not p[S2].exists() and p[S3].exists()                 # S3: the fork the job ended on, kept
    assert X.read_forks(rig.seat) == []


def sub_runner(rig):
    eng = from_dict({"engines": [{"harness": "claude", "model": "m", "auth": "sub:claude-x"}]})
    env = {"PATH": f"{rig.seat.parent / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
           "FAKE_DIR": str(rig.seat.parent / "fake"), "OFFICE_SEAT_ROOT": "/seat", "HOME": str(rig.seat.parent)}
    return Runner(eng, rig.seat, env=env, sleep=lambda s: None, liveness_s=20, announce=rig.lines.append)


def test_leftover_record_from_a_dead_runner(rig, tmp_path):
    home = rig.seat / "home" / "claude-x"                         # sub: login: the config dir is in the seat
    p = transcripts(home, S2, S3)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / f"{S3}.jsonl").write_text("{}\n")
    (home / "projects" / "link").symlink_to(outside)              # a symlinked project dir is never entered
    (rig.seat / X.FORKS_NAME).write_text(json.dumps({"version": 1, "forks": [
        {"session_id": S2, "engine": "claude/m/-/sub:claude-x"},  # ours: removed
        {"session_id": S3, "engine": "claude/other/-/none"},      # not one of this seat's engines: left alone
        {"session_id": "../../x", "engine": "claude/m/-/sub:claude-x"}]}))
    rig.steps({"events": claude_ok(S1)})
    assert sub_runner(rig).run("do the task").status == "ok"
    assert not p[S2].exists() and p[S3].exists() and (outside / f"{S3}.jsonl").exists()
    assert X.read_forks(rig.seat) == []


def test_leftover_record_never_reaches_a_config_dir_outside_the_seat(rig):
    p = transcripts(rig.cfg, S2)                                  # CLAUDE_CONFIG_DIR outside the seat folder
    (rig.seat / X.FORKS_NAME).write_text(json.dumps({"version": 1, "forks": [
        {"session_id": S2, "engine": "claude/m/-/none"}]}))      # forged by the seat
    rig.steps({"events": claude_ok(S1)})
    assert rig.runner().run("do the task").status == "ok"
    assert p[S2].exists() and any("outside the seat folder" in x for x in rig.lines)


def test_confirmed_cut_fork_survives_a_later_failed_compact(rig):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    p = transcripts(rig.cfg, S2, S3)
    s4 = "44444444-4444-4444-8444-444444444444"
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["r1"])}},
              {"events": claude_ok(S2), "write": {REQ: req("compact")}},          # the cut fork: confirmed
              {"events": [{"type": "system", "subtype": "init", "session_id": S3},
                          {"type": "result", "subtype": "error_during_execution", "is_error": True}], "exit": 1},
              {"events": claude_ok(s4)})
    assert rig.runner().run("do the task").status == "ok"
    compact = rig.launches()[2]
    assert flags(compact)["resume"] == S2 and flags(compact)["fork"]
    assert p[S2].exists() and not p[S3].exists()


def test_delete_session_never_follows_symlinks(tmp_path):
    real = tmp_path / "real"
    transcripts(real, S2)
    link = tmp_path / "link"
    link.symlink_to(real)
    assert X.delete_session(link, S2) == 0                       # symlinked config dir
    mid = tmp_path / "mid"
    mid.symlink_to(tmp_path)
    assert X.delete_session(mid / "real", S2) == 0               # a symlink earlier on the path
    cfg2 = tmp_path / "cfg2"
    (cfg2).mkdir()
    (cfg2 / "projects").symlink_to(real / "projects")            # symlinked projects dir
    assert X.delete_session(cfg2, S2) == 0
    cfg3 = tmp_path / "cfg3"
    (cfg3 / "projects" / "p").mkdir(parents=True)
    (cfg3 / "projects" / "p" / f"{S2}.jsonl").symlink_to(real / "projects" / "-seat" / f"{S2}.jsonl")
    assert X.delete_session(cfg3, S2) == 0                       # a symlinked transcript is not a regular file
    assert (real / "projects" / "-seat" / f"{S2}.jsonl").exists()
    assert X.delete_session(real, "not-a-uuid") == 0
    assert X.delete_session(real, S2) == 1 and not (real / "projects" / "-seat" / f"{S2}.jsonl").exists()


def test_no_forks_file_without_forks(rig):
    rig.steps({"events": claude_ok(S1)})
    assert rig.runner().run("do the task").status == "ok"
    assert not (rig.seat / X.FORKS_NAME).exists()


# --- per-engine context window -------------------------------------------------------------------------------------

def test_engine_context_window_config():
    base = {"harness": "claude", "model": "m", "auth": "none"}
    e = from_dict({"engines": [dict(base, context_window=1_000_000)]}).engines[0]
    assert e.context_window == 1_000_000 and e.key == from_dict({"engines": [base]}).engines[0].key
    from runner.config import ConfigError
    for bad in (True, "200000", 10, 10 ** 9, 2.5e5):
        with pytest.raises(ConfigError):
            from_dict({"engines": [dict(base, context_window=bad)]})


def test_engine_window_reaches_office_context_list(rig):
    t, _ = session_with_tools()
    t.write(rig.cfg)
    rig.steps({"events": claude_ok(S1)})
    eng = from_dict({"engines": [{"harness": "claude", "model": "m", "auth": "none", "context_window": 50_000}]})
    env = {"PATH": f"{rig.seat.parent / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
           "FAKE_DIR": str(rig.seat.parent / "fake"), "CLAUDE_CONFIG_DIR": str(rig.cfg), "OFFICE_SEAT_ROOT": "/seat",
           "HOME": str(rig.seat.parent)}
    res = Runner(eng, rig.seat, env=env, sleep=lambda s: None, liveness_s=20).run("do the task")
    assert res.status == "ok", res.as_dict()
    info = json.loads((rig.seat / X.CTX_DIR / X.SESSION_NAME).read_text())
    assert info["context_window"] == 50_000
    r = office("list", "--json", "--seat-root", str(rig.seat), env_extra={"OFFICE_CONTEXT_WINDOW": "300000"})
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["fill"]["window_tokens"] == 50_000      # the engine's own beats the env default
    assert X.context_fill([], env={"OFFICE_CONTEXT_WINDOW": "300000"}, window=True)["window_tokens"] == 300000


def test_planted_forks_record_symlink_is_never_written_through(rig, tmp_path):
    t, ids = session_with_tools()
    t.write(rig.cfg)
    transcripts(rig.cfg, S2, S3)
    target = tmp_path / "outside.json"
    target.write_text("keep")
    (rig.seat / X.FORKS_NAME).symlink_to(target)
    rig.steps({"events": claude_ok(S1), "write": {REQ: req("cut", ids["r1"])}},
              {"events": claude_overloaded(S2)}, {"events": claude_ok(S3)})
    assert rig.runner().run("do the task").status == "ok"
    assert target.read_text() == "keep" and not (rig.seat / X.FORKS_NAME).is_symlink()
