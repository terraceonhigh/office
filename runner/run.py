"""The seat runner: walk the seat's engine array, launch the harness through office-launch, classify, fail over.

    python -m runner check  [--config FILE]
    python -m runner run    [--config FILE] [--seat-dir DIR] [options] PROMPT

One job at a time per seat (a non-blocking flock in the seat folder; a second job exits 4 and launches nothing).
At job start the array is walked from the top, skipping engines still cooling down; within a job the runner only
moves forward, so it returns to the primary only between jobs, after its cooldown. Per class:

    ok      done (a proactive quota threshold still cools the engine for later jobs)
    retry   same engine, exponential backoff, at most --retry-max times; then fail over
    quota   engine cools until the reported reset (else --quota-cooldown-s); fail over
    auth    engine cools --auth-cooldown-s; sponsor alert; fail over
    crash   harness died by a signal (OOM, SIGSEGV, SIGABRT): fail over at once, no cooldown
    config  stop and alert, no failover                                       exit 2
    task    report, no failover                                               exit 1
    hung    no event for --liveness-s: kill the process group, retry once, then fail over
    every engine failed or cooling: stop                                      exit 3

The runner only sets OFFICE_ENGINE, OFFICE_MODEL, OFFICE_EFFORT, OFFICE_EVENTS and OFFICE_AUTH on the inherited
environment: the same seat JWT/env goes to every engine and nothing is added. OFFICE_AUTH=sub:<name> only selects
which of the seat's own login folders the vendor harness reads (office-launch); it grants nothing.
Exit codes: 0 ok, 1 task, 2 config (also: bad engine config or state file), 3 exhausted, 4 busy, 64 usage.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from runner import classify as C
from runner.config import ConfigError, Engine, SeatEngines, load
from runner.state import State, StateError

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LAUNCHER = (str(ROOT / "launchers" / "office-launch"),)
DEFAULT_CONFIG = "/run/office/engines.toml"          # operator-owned, read-only in the seat; never under /seat
STATE_NAME = "runner-state.json"
LOCK_NAME = ".runner.lock"
COMMANDS_LOG = Path("scratch") / "office-bash" / "commands.jsonl"
EXIT_OK, EXIT_TASK, EXIT_CONFIG, EXIT_EXHAUSTED, EXIT_BUSY, EXIT_USAGE = 0, 1, 2, 3, 4, 64
SET_KEYS = ("OFFICE_ENGINE", "OFFICE_MODEL", "OFFICE_EFFORT", "OFFICE_EVENTS", "OFFICE_AUTH")
MAX_LINE = 4 << 20

CONTEXT_HEAD = ("Context, not a new instruction. This job was started earlier and stopped ({why}); it is being "
                "restarted on engine {engine}. Below are the seat's handover.md and the last office.bash commands, "
                "for orientation only. Check what was already done before repeating any side effect.")


@dataclass
class Attempt:
    engine: str
    cls: str
    detail: str


@dataclass
class JobResult:
    status: str                       # ok | task | config | exhausted | busy
    exit_code: int
    engine: str | None = None
    detail: str = ""
    attempts: list[Attempt] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"status": self.status, "exit_code": self.exit_code, "engine": self.engine, "detail": self.detail,
                "attempts": [a.__dict__ for a in self.attempts]}


def _tail_lines(path: Path, n: int, max_bytes: int = 256 << 10) -> list[str]:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read()
    except OSError:
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]                                   # first line is probably cut
    return lines[-n:] if n > 0 else []


class Runner:
    def __init__(self, engines: SeatEngines, seat_dir: Path | str, *,
                 launcher: tuple[str, ...] | list[str] = DEFAULT_LAUNCHER,
                 env: dict | None = None,
                 liveness_s: float = 1200, retry_max: int = 3, backoff_s: float = 5, backoff_max_s: float = 300,
                 quota_used_pct: float = 90, quota_cooldown_s: float = 3600, max_cooldown_s: float = 8 * 86400,
                 auth_cooldown_s: float = 3600, kill_grace_s: float = 5,
                 context_lines: int = 50, context_max_chars: int = 20000,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 announce: Callable[[str], None] | None = None, seat: str | None = None):
        self.engines, self.seat_dir = engines, Path(seat_dir)
        self.launcher = tuple(launcher)
        self.env = dict(os.environ if env is None else env)
        self.liveness_s, self.retry_max = float(liveness_s), int(retry_max)
        self.backoff_s, self.backoff_max_s = float(backoff_s), float(backoff_max_s)
        self.quota_used_pct, self.quota_cooldown_s = float(quota_used_pct), float(quota_cooldown_s)
        self.max_cooldown_s, self.auth_cooldown_s = float(max_cooldown_s), float(auth_cooldown_s)
        self.kill_grace_s = float(kill_grace_s)
        self.context_lines, self.context_max_chars = int(context_lines), int(context_max_chars)
        self.clock, self.sleep = clock, sleep
        self._announce = announce
        self.seat = seat or self.env.get("OFFICE_SEAT") or "seat"

    # --- small pieces ---------------------------------------------------------------------------------------

    def engine_env(self, e: Engine) -> dict:
        env = dict(self.env)
        for k in SET_KEYS:
            env.pop(k, None)
        env.update(OFFICE_ENGINE=e.harness, OFFICE_MODEL=e.model, OFFICE_EVENTS="json")
        if e.effort:
            env["OFFICE_EFFORT"] = e.effort
        env["OFFICE_AUTH"] = e.auth      # sub:<name> selects that login folder in office-launch; identity only, no new rights
        return env

    def announce(self, line: str) -> None:
        if self._announce is None:
            return
        try:
            self._announce(f"[{self.seat}] {line}")
        except Exception:                                  # best effort, never blocks or fails a job
            pass

    def context_prompt(self, prompt: str, engine: Engine, why: str) -> str:
        try:
            handover = (self.seat_dir / "handover.md").read_text(encoding="utf-8", errors="replace")
        except OSError:
            handover = "(no handover.md)"
        cmds = "\n".join(_tail_lines(self.seat_dir / COMMANDS_LOG, self.context_lines)) or "(none)"
        handover, cmds = handover.replace("\x00", ""), cmds.replace("\x00", "")   # seat-written; NUL breaks argv
        half = self.context_max_chars // 2
        handover = handover if len(handover) <= half else "[...]\n" + handover[-half:]
        cmds = cmds if len(cmds) <= half else "[...]\n" + cmds[-half:]
        return (CONTEXT_HEAD.format(why=why, engine=engine.key) +
                f"\n\n--- handover.md ---\n{handover.rstrip()}\n--- last office.bash commands (commands.jsonl) ---\n"
                f"{cmds}\n--- end of context ---\n\nThe task, unchanged:\n{prompt}")

    # --- one launch ---------------------------------------------------------------------------------------

    def _kill(self, p: subprocess.Popen) -> None:
        for sig, grace in ((signal.SIGTERM, self.kill_grace_s), (signal.SIGKILL, 10.0)):
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                pass
            try:
                p.wait(timeout=grace)
                # The leader is gone; SIGKILL the rest of the group too (a TERM-ignoring child may remain).
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                return
            except subprocess.TimeoutExpired:
                continue

    def attempt(self, e: Engine, prompt: str) -> tuple[C.Signal, list[C.Signal]]:
        """Run once. Returns (final signal, soft quota signals)."""
        signals: list[C.Signal] = []
        with tempfile.TemporaryFile() as err:
            try:
                p = subprocess.Popen([*self.launcher, "run", prompt], env=self.engine_env(e), cwd=self.seat_dir,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                                     start_new_session=True)
            except (OSError, ValueError) as x:                     # ValueError: e.g. a NUL in argv
                return C.Signal(C.CONFIG, detail=f"cannot start launcher: {x}"), []
            q: queue.Queue = queue.Queue()

            def read():
                try:
                    # Bounded read: a newline-free flood never grows memory past MAX_LINE per chunk.
                    for raw in iter(lambda: p.stdout.readline(MAX_LINE), b""):
                        q.put(raw)
                finally:
                    q.put(None)

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            hung = False
            last = time.monotonic()
            exited_at = None
            try:
                while True:
                    try:
                        raw = q.get(timeout=min(1.0, self.liveness_s))
                    except queue.Empty:
                        now = time.monotonic()
                        if p.poll() is not None:              # exited; a stray holder of stdout must not stall us
                            exited_at = exited_at or now
                            if now - exited_at >= 2:
                                break
                        elif now - last >= self.liveness_s:
                            hung = True
                            break
                        continue
                    if raw is None:
                        break
                    last = time.monotonic()
                    try:
                        ev = json.loads(raw)
                    except ValueError:
                        continue
                    s = C.classify_event(e.harness, ev, self.quota_used_pct)
                    if s:
                        signals.append(s)
                if not hung:
                    try:
                        p.wait(timeout=self.liveness_s)
                    except subprocess.TimeoutExpired:
                        hung = True
            finally:
                if hung or p.poll() is None:
                    self._kill(p)
                # Whatever is left of the harness's process group (a child still holding stdout) goes too.
                # office.bash's detached jobs run in their own sessions, so they are not touched.
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                reader.join(5)
                if not reader.is_alive():
                    p.stdout.close()
            soft = [s for s in signals if s.soft and s.cls == C.QUOTA]
            done = next((s for s in signals if s.cls == C.OK and not s.soft), None)
            if hung and done:                       # result already reported; it only hung on shutdown: not a rerun
                return done, soft
            if hung:
                return C.Signal(C.HUNG, detail=f"no events for {self.liveness_s:g}s; process group killed"), soft
            err.seek(0, os.SEEK_END)
            err.seek(max(0, err.tell() - (64 << 10)))
            stderr = err.read().decode("utf-8", "replace")
        return C.decide(e.harness, signals, p.returncode, stderr, self.quota_used_pct), soft

    # --- a job --------------------------------------------------------------------------------------------

    def _cool(self, st: State, e: Engine, reset: float | None, default_s: float) -> float:
        now = self.clock()
        until = reset if reset and reset > now else now + default_s
        until = min(until, now + self.max_cooldown_s)
        st.set_cooldown(e.key, until)
        return until

    def run(self, prompt: str) -> JobResult:
        self.seat_dir.mkdir(parents=True, exist_ok=True)
        lock = open(self.seat_dir / LOCK_NAME, "a+")
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return JobResult("busy", EXIT_BUSY, detail="another job is running in this seat")
            try:
                st = State(self.seat_dir / STATE_NAME)
            except StateError as x:
                self.announce(f"runner stopped: {x}")
                return JobResult("config", EXIT_CONFIG, detail=str(x))
            return self._job(st, prompt)
        finally:
            lock.close()

    def _job(self, st: State, prompt: str) -> JobResult:
        now = self.clock()
        usable = [e for e in self.engines.engines if st.cooldown_until(e.key) <= now]
        res = JobResult("exhausted", EXIT_EXHAUSTED)
        if not usable:
            soonest = min(st.cooldown_until(e.key) for e in self.engines.engines)
            res.detail = f"every engine is cooling down (first free at {soonest:.0f})"
            self.announce(f"no engine available: {res.detail}")
            return res
        why = None
        for i, e in enumerate(usable):
            retries = hung_retried = 0
            while True:
                p = prompt if why is None else self.context_prompt(prompt, e, why)
                sig, soft = self.attempt(e, p)
                res.attempts.append(Attempt(e.key, sig.cls, sig.detail))
                for s in soft:
                    self._cool(st, e, s.reset_at, self.quota_cooldown_s)
                if sig.cls != C.OK:
                    st.set_error(e.key, sig.cls, sig.detail, self.clock())
                st.save()
                why = f"{e.key}: {sig.cls}"
                if sig.cls == C.OK:
                    res.status, res.exit_code, res.engine, res.detail = "ok", EXIT_OK, e.key, sig.detail
                    return res
                if sig.cls in (C.TASK, C.CONFIG):
                    res.status, res.engine, res.detail = sig.cls, e.key, sig.detail
                    res.exit_code = EXIT_TASK if sig.cls == C.TASK else EXIT_CONFIG
                    if sig.cls == C.CONFIG:
                        self.announce(f"stopped on config error, no failover ({e.key}): {sig.detail}")
                    return res
                if sig.cls == C.RETRY and retries < self.retry_max:
                    self.sleep(min(self.backoff_max_s, self.backoff_s * (2 ** retries)))
                    retries += 1
                    continue
                if sig.cls == C.CRASH:
                    break                                      # next engine now; no retry, no cooldown
                if sig.cls == C.HUNG and not hung_retried:
                    hung_retried = 1
                    continue
                if sig.cls == C.QUOTA:
                    self._cool(st, e, sig.reset_at, self.quota_cooldown_s)
                elif sig.cls == C.AUTH:
                    self._cool(st, e, None, self.auth_cooldown_s)
                    self.announce(f"sponsor: engine {e.key} cannot log in ({sig.detail}); please re-authenticate")
                st.save()
                break
            nxt = usable[i + 1].key if i + 1 < len(usable) else None
            if nxt:
                self.announce(f"engine {e.key} failed ({sig.cls}); switching to {nxt}")
        res.detail = "every engine failed: " + "; ".join(f"{a.engine} {a.cls}" for a in res.attempts)
        self.announce(res.detail)
        return res


# --- CLI ----------------------------------------------------------------------------------------------------

def office_announcer(tool: str, base_args: dict, text_arg: str) -> Callable[[str], None] | None:
    """`office call TOOL --args {...}` in the background, if `office` is on PATH. Never waits for it.
    (A zombie may remain until the runner exits; the runner is one job per process.)"""
    exe = shutil.which("office")
    if not exe or not tool:
        return None

    def send(line: str) -> None:
        # Fire and forget: own session, never waited on, so it outlives the runner and never blocks it.
        subprocess.Popen([exe, "call", tool, "--args", json.dumps({**base_args, text_arg: line})],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    return send


def _inside(path: Path, root: Path) -> bool:
    p, r = os.path.realpath(path), os.path.realpath(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="office-runner", description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("check", "run"))
    ap.add_argument("prompt", nargs="?")
    ap.add_argument("--config", default=os.environ.get("OFFICE_ENGINES_FILE", DEFAULT_CONFIG))
    ap.add_argument("--seat-dir", default=os.environ.get("OFFICE_SEAT_ROOT", "/seat"))
    ap.add_argument("--liveness-s", type=float, default=1200)
    ap.add_argument("--retry-max", type=int, default=3)
    ap.add_argument("--backoff-s", type=float, default=5)
    ap.add_argument("--quota-used-pct", type=float, default=90)
    ap.add_argument("--quota-cooldown-s", type=float, default=3600)
    ap.add_argument("--auth-cooldown-s", type=float, default=3600)
    ap.add_argument("--context-lines", type=int, default=50)
    ap.add_argument("--announce-tool", default=os.environ.get("OFFICE_ANNOUNCE_TOOL", ""))
    ap.add_argument("--announce-args", default=os.environ.get("OFFICE_ANNOUNCE_ARGS", "{}"))
    ap.add_argument("--announce-text-arg", default="text")
    a = ap.parse_args(argv)
    try:
        engines = load(a.config)
        if _inside(Path(a.config), Path(a.seat_dir)):
            raise ConfigError(f"{a.config} is inside the seat folder, which the seat can write; refusing")
    except ConfigError as x:
        print(json.dumps({"status": "config", "exit_code": EXIT_CONFIG, "detail": str(x)}))
        return EXIT_CONFIG
    if a.cmd == "check":
        print(json.dumps({"status": "ok", "engines": [e.key for e in engines.engines]}))
        return EXIT_OK
    if not a.prompt:
        ap.print_usage(sys.stderr)
        return EXIT_USAGE
    try:
        base = json.loads(a.announce_args)
        assert isinstance(base, dict)
    except (ValueError, AssertionError):
        print("--announce-args must be a JSON object", file=sys.stderr)
        return EXIT_USAGE
    r = Runner(engines, a.seat_dir, liveness_s=a.liveness_s, retry_max=a.retry_max, backoff_s=a.backoff_s,
               quota_used_pct=a.quota_used_pct, quota_cooldown_s=a.quota_cooldown_s,
               auth_cooldown_s=a.auth_cooldown_s, context_lines=a.context_lines,
               announce=office_announcer(a.announce_tool, base, a.announce_text_arg))
    res = r.run(a.prompt)
    print(json.dumps(res.as_dict()))
    return res.exit_code
