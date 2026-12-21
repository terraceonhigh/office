"""office.bash runtime: run one bash command for a seat, with a model-set timeout, a confined starting directory,
a filtered environment, full output on disk and a log line per command. SPEC section 2, invariant 11.

Adapted from microsoft/FreeHand@6c7f58f, src/freehand/runtime/agent.py (MIT, Copyright (c) Microsoft Corporation;
licence text in _vendor/freehand/LICENSE): the bash tool description (_tool_specs), the timeout_s validation
(invalid_arguments and tool_bash), the body of Agent.tool_bash and truncate_middle. Dropped: the prompt-cache
keepalive, hooks, tools_gate, cancel lock, journal and meter.

Standard library only. Bad input raises BashError and nothing is run (fail closed).
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from office_bash._vendor.freehand import shellenv
from office_bash._vendor.freehand.safepath import OutsideRoot, check_within

MAX_TIMEOUT_S = 86400
DEFAULT_ENV_POLICY: dict[str, Any] = {"inherit": "all", "ignore_default_excludes": False,
                                      "exclude": ["*JWT*", "OFFICE_SEAT_JWT*"]}
READ_CAP = 4_000_000          # bytes read back from the output file (2 MB head + 2 MB tail), as in FreeHand

DESCRIPTION = (
    "Run a bash command (bash -lc) in the seat folder. Returns combined stdout+stderr and the exit code; the process "
    "group is killed after timeout_s seconds (default 120). For a job that should keep running, start it detached and "
    "log to a file: nohup CMD > LOG 2>&1 &  then read LOG later. `office` on PATH reaches the gateway: office tools; "
    "office call TOOL --args JSON [--wait S]. This seat caps any one call (often 900 s); a call asking for more is refused, "
    "so detach long work. `--wait S` waits inside the command, so give the call a timeout_s above S + 30. "
    "Your context is yours to manage: office context list (turns, safe cut points, fill); office context cut --at ID "
    "--note TEXT | compact | reset (from handover.md) take effect when your turn ends."
)

TOOL_SPEC: dict[str, Any] = {
    "name": "bash",
    "description": DESCRIPTION,
    "inputSchema": {
        "type": "object",
        "properties": {
            "command": {"type": "string"},
            "timeout_s": {"type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_S,
                          "description": "seconds before the command is killed"},
            "cwd": {"type": "string", "description": "directory under the seat folder"},
        },
        "required": ["command"],
        "additionalProperties": False,
    },
}


class BashError(ValueError):
    """Bad input; nothing was run."""


@dataclass
class BashResult:
    text: str              # combined stdout+stderr, middle-truncated to max_chars, plus the trailer line
    exit_code: int | None  # None when killed
    killed: bool           # True when the timeout fired
    duration_s: float
    output_path: Path      # full output on disk (under log_dir/outputs/)


def truncate_middle(text: str, limit: int, full_path: str | None) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    head = limit // 2
    tail = limit - head
    removed = len(text) - head - tail
    where = f"; full output: {full_path}" if full_path else ""
    return text[:head] + f"\n…[{removed} chars truncated{where}]…\n" + text[-tail:]


def parse_timeout(raw: Any, what: str = "timeout_s") -> int:
    """An integer number of seconds from 1 to 86400, or BashError. Accepts an int, a float that int() maps into range,
    or a string of ASCII digits. bool is refused (it is an int in Python, but never a timeout)."""
    if isinstance(raw, bool):
        raise BashError(f"bash: {what} must be a number of seconds, got {json.dumps(raw)}; the command was not run")
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, float):
        try:
            value = int(raw)
        except (ValueError, OverflowError):
            raise BashError(f"bash: {what} must be a number of seconds, got {raw!r}; the command was not run") from None
    elif isinstance(raw, str) and raw.strip().isascii() and raw.strip().isdigit():
        value = int(raw.strip())
    else:
        shown = json.dumps(raw, default=repr)[:200]
        raise BashError(f"bash: {what} must be a number of seconds, got {shown}; the command was not run")
    if value < 1 or value > MAX_TIMEOUT_S:
        raise BashError(f"bash: {what} must be between 1 and {MAX_TIMEOUT_S} seconds, got {value}; "
                        "the command was not run")
    return value


def _confined_dir(real_root: Path, rel: str) -> Path:
    """*rel* (relative to the seat root) as a real existing directory under it, or BashError."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise BashError("bash: cwd must be a non-empty path under the seat folder; the command was not run")
    try:
        p = check_within(real_root, real_root / rel, allow_root=True)
    except (OutsideRoot, ValueError, TypeError) as exc:
        raise BashError(f"bash: cwd {rel!r} is not under the seat folder ({exc}); the command was not run") from None
    real = os.path.realpath(p)
    root = str(real_root)
    if not (real == root or real.startswith(root + os.sep)):
        raise BashError(f"bash: cwd {rel!r} leads outside the seat folder; the command was not run")
    if not os.path.isdir(real):
        raise BashError(f"bash: cwd {rel!r} is not an existing directory; the command was not run")
    return Path(real)


def _resolve_cwd(real_root: Path, cwd: str | None) -> Path:
    if cwd is not None:
        return _confined_dir(real_root, cwd)
    if os.path.isdir(real_root / "workspace"):
        return _confined_dir(real_root, "workspace")       # same checks: a symlinked workspace can't lead out
    return real_root


def _open_output(out_dir: Path) -> tuple[int, Path]:
    """A new, unique outputs/<n>.txt, created exclusively (a planted file or link in its place is refused). Opened
    read-write: the output is read back through this same descriptor, never by path, because the command can replace
    the path (a FIFO would block the read-back forever, a link to /dev/zero would never end)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    nums = [int(p.stem) for p in out_dir.glob("*.txt") if p.stem.isdigit()]
    n = max(nums, default=0) + 1
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(10000):
        path = out_dir / f"{n}.txt"
        try:
            return os.open(path, flags, 0o600), path
        except FileExistsError:
            n += 1
    raise OSError(f"no free output file name in {out_dir}")


def _pread_exact(fd: int, n: int, offset: int) -> bytes:
    chunks, got = [], 0
    while got < n:
        b = os.pread(fd, min(n - got, 1 << 20), offset + got)
        if not b:
            break
        chunks.append(b)
        got += len(b)
    return b"".join(chunks)


def _read_back(fd: int, path: Path) -> str:
    """At most READ_CAP bytes (head and tail) of the output, through the descriptor bash wrote to. The size is taken
    once; a detached job still writing to the inherited stdout can't make the read grow past it."""
    size = os.fstat(fd).st_size
    if size <= READ_CAP:
        raw = _pread_exact(fd, size, 0)
    else:
        half = READ_CAP // 2
        raw = (_pread_exact(fd, half, 0) + f"\n…[{size - READ_CAP} bytes omitted here; full output: {path}]…\n".encode()
               + _pread_exact(fd, half, size - half))
    return raw.decode("utf-8", errors="replace")


def _append_log(log_dir: Path, entry: dict) -> None:
    """One JSON line onto log_dir/commands.jsonl. Non-blocking open and regular files only: a FIFO or device planted
    under that name (the seat can write there) is refused instead of hanging the server."""
    log_dir.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    lfd = os.open(log_dir / "commands.jsonl", flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(lfd).st_mode):
            raise OSError(f"{log_dir / 'commands.jsonl'} is not a regular file")
        os.set_blocking(lfd, True)
        data = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
        while data:
            data = data[os.write(lfd, data):]
    finally:
        os.close(lfd)


def run_bash(command: str, *, seat_root: Path, timeout_s: int | float | str | None = None,
             cwd: str | None = None, log_dir: Path | None = None,
             default_timeout_s: int = 120, max_chars: int = 40000,
             env_policy: dict | None = None, max_timeout_s: int = MAX_TIMEOUT_S) -> BashResult:
    # ---- validate everything before touching disk or spawning ---- #
    if not isinstance(command, str) or not command.strip():
        raise BashError("bash: command must be a non-empty string; nothing was run")
    if "\x00" in command:
        raise BashError("bash: command contains a NUL byte; nothing was run")
    timeout = parse_timeout(default_timeout_s if timeout_s is None else timeout_s)
    ceiling = parse_timeout(max_timeout_s, "max_timeout_s")
    if timeout > ceiling:                # seat policy: no single call may hold the agent longer than this
        raise BashError(f"bash: timeout_s {timeout} is over this seat's limit of {ceiling}s; nothing was run. "
                        "For longer work, start it detached (nohup CMD > LOG 2>&1 &) and check LOG in later calls.")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 0:
        raise BashError("bash: max_chars must be a non-negative integer; nothing was run")
    try:
        real_root = Path(os.path.realpath(os.fspath(seat_root)))
    except TypeError:
        raise BashError("bash: seat_root must be a path; nothing was run") from None
    if not real_root.is_dir():
        raise BashError(f"bash: seat folder {real_root} is not a directory; nothing was run")
    workdir = _resolve_cwd(real_root, cwd)
    policy = env_policy if isinstance(env_policy, dict) and env_policy else DEFAULT_ENV_POLICY
    env = shellenv.filter_env(dict(os.environ), policy)
    shell = shutil.which("bash", path=env.get("PATH")) or shutil.which("bash") or "/bin/bash"

    # ---- output file and log location; a log that can't be written is reported, not fatal ---- #
    notes: list[str] = []
    log_dir = Path(log_dir) if log_dir is not None else real_root / "scratch" / "office-bash"
    try:
        fd, out_path = _open_output(log_dir / "outputs")
    except OSError as exc:
        import tempfile
        notes.append(f"[office.bash: could not write to {log_dir} ({exc}); output kept in a temporary file]")
        fd, name = tempfile.mkstemp(prefix="office-bash-", suffix=".txt")
        out_path = Path(name)

    # ---- run (FreeHand tool_bash) ---- #
    t1 = time.monotonic()
    killed = False
    try:
        try:
            p = subprocess.Popen([shell, "-lc", command], cwd=workdir, stdout=fd, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, start_new_session=True, env=env)
        except (OSError, ValueError) as exc:
            raise BashError(f"bash: could not start the command ({exc}); nothing was run") from None
        try:
            rc: int | None = p.wait(timeout)
        except subprocess.TimeoutExpired:
            killed = True
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            p.wait()
            rc = None
        except BaseException:                       # interrupted: never leave the group running
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            p.wait()
            raise
        dur = time.monotonic() - t1
        # Not killpg after a normal exit: a job started with `nohup ... &` must survive.

        try:
            text = _read_back(fd, out_path)
        except OSError as exc:
            text = f"[office.bash: could not read the output back ({exc})]\n"
    finally:
        os.close(fd)
    shown = truncate_middle(text, max_chars, str(out_path))
    tail = f"[killed after {timeout}s timeout]" if killed else f"[exit {rc}, {dur:.1f}s]"

    entry = {"ts": time.time(), "command": command, "cwd": str(workdir), "timeout_s": timeout,
             "exit_code": rc, "killed": killed, "duration_s": round(dur, 3), "output_path": str(out_path)}
    try:
        _append_log(log_dir, entry)
    except OSError as exc:
        notes.append(f"[office.bash: command log not written ({exc})]")

    body = (shown.rstrip("\n") + "\n" if shown.strip() else "") + "".join(n + "\n" for n in notes)
    return BashResult(text=body + tail, exit_code=rc, killed=killed, duration_s=dur, output_path=out_path)
