"""Model-driven context management ("the model holds the scissors"): read a claude session transcript, find the
points it may safely be cut at, and pass a seat's cut / reset / compact request to the runner. Standard library only.

The seat asks; the runner acts. `office context cut|reset|compact` (office_bash/cli.py) only writes a request file in
the seat folder. The runner reads it after the harness turn ends, checks it again here, and continues the job on a
fork of the session (claude) or fresh from handover.md (any harness). Nothing in the request is trusted: the cut point
must be a safe point on the runner's own session, which the runner learned from the harness, not from the seat.

Ported from T3 Code (MIT, Copyright (c) 2026 T3 Tools Inc.; see THIRD_PARTY.md), at commit 9528e0d:
apps/server/src/orchestration-v2/Adapters/claudePreparedCompaction.ts: the transcript reader's give-up rule (a line
that is not a JSON object makes the whole read fail; a partial last line of a live file is ignored), activeChain,
isChainEntry, isCompletedEntry, blockIds, messageIdOf, compactedAfter and claudeCompactionCutPoint (generalised here
from "the newest safe point" to "every safe point"); ClaudeAdapter.ts: the 33,000-token auto-compact reserve;
BackgroundCompaction.ts: the 0.65 start ratio, used here only as an advisory line in `office context list`.

Claude's transcript format is undocumented. Anything unrecognised raises Unavailable, and callers fall back to a
reset from handover.md rather than guess.
"""
from __future__ import annotations

import json
import math
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CHAIN_TYPES = frozenset({"user", "assistant", "attachment", "system"})
CTX_DIR = Path("scratch") / "office-context"
REQUEST_NAME, SESSION_NAME = "request.json", "session.json"
ACTIONS = ("cut", "reset", "compact")
MAX_REQUEST_BYTES = 16 << 10
MAX_SESSION_BYTES = 16 << 10
MAX_NOTE_CHARS = 4000
MAX_LINE_BYTES = 32 << 20                     # one transcript line can be large (tool output, images)
MAX_TRANSCRIPT_BYTES = 1 << 30
PREVIEW_CHARS = 80
AUTO_COMPACT_RESERVE_TOKENS = 33_000          # T3: claude compacts this far short of the window [A]
BACKGROUND_START_RATIO = 0.65                 # T3: start preparing a compaction at 65% of the compaction point
DEFAULT_WINDOW_TOKENS = 200_000               # [A] overridable with OFFICE_CONTEXT_WINDOW


STUCK = "the request file could not be removed"


class Unavailable(Exception):
    """The transcript (or request) is missing, unreadable or in a shape this module does not recognise."""


class RequestError(ValueError):
    """The seat's request is malformed; it is refused, nothing is cut."""


def is_uuid(value) -> bool:
    return isinstance(value, str) and bool(UUID.match(value))


# --- safe file access (every file here is seat-writable) ----------------------------------------------------------

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def open_regular(path: Path | str, max_bytes: int, dir_fd: int | None = None):
    """Open for reading without following a final symlink and without blocking on a FIFO; only a regular file no
    larger than max_bytes. Raises Unavailable."""
    flags = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise Unavailable(f"{path} does not exist") from None
    except OSError as e:
        raise Unavailable(f"cannot open {path} ({e.strerror or e})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unavailable(f"{path} is not a regular file")
        if st.st_size > max_bytes:
            raise Unavailable(f"{path} is larger than {max_bytes} bytes")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _strict_json(raw: bytes):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(items)

    def no_const(name):
        raise ValueError(f"{name} is not allowed")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=no_const)


def ctx_dir_fd(seat_dir: Path | str, create: bool = False, owner: tuple[int, int] | None = None) -> int | None:
    """An fd on <seat>/scratch/office-context, opened one component at a time with O_NOFOLLOW, so a symlink the
    seat planted anywhere on the way is refused rather than followed (and cannot be swapped in between a check and
    the use). None if it is missing (and not created) or not a plain directory. The caller closes the fd.
    owner: (uid, gid) for folders this call creates, when the runner is not the seat's user (--harness-user), so the
    seat can still write its own requests there."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
    try:
        fd = os.open(seat_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    for part in CTX_DIR.parts:
        try:
            made = False
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass
            nfd = os.open(part, flags, dir_fd=fd)
            if made and owner is not None:
                os.fchown(nfd, *owner)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nfd
    return fd


def ctx_dir(seat_dir: Path | str) -> Path | None:
    """The context folder's path if it is usable (see ctx_dir_fd), created if needed."""
    fd = ctx_dir_fd(seat_dir, create=True)
    if fd is None:
        return None
    os.close(fd)
    return Path(seat_dir) / CTX_DIR


def write_json_in(seat_dir: Path | str, name: str, obj, owner: tuple[int, int] | None = None) -> None:
    """Atomic write of <ctx dir>/<name>, all through the directory fd: a temp file created with O_EXCL|O_NOFOLLOW,
    then renamed over the name (a planted symlink is replaced, never written through). Raises OSError."""
    fd = ctx_dir_fd(seat_dir, create=True, owner=owner)
    if fd is None:
        raise OSError(f"{Path(seat_dir) / CTX_DIR} is missing, not a directory, or reached through a symlink")
    data = json.dumps(obj, ensure_ascii=False, indent=1).encode("utf-8")
    tmp = f".{name}.{os.getpid()}.{os.urandom(6).hex()}"
    try:
        wfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o644, dir_fd=fd)
        try:
            with os.fdopen(wfd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=fd)
            except OSError:
                pass
            raise
    finally:
        os.close(fd)


def printable(text: str) -> str:
    """No control characters or lone surrogates (they break a terminal or a non-UTF-8-safe stdout)."""
    return "".join(ch for ch in text if ord(ch) >= 32 and ord(ch) != 127 and not 0xD800 <= ord(ch) <= 0xDFFF)


def _str(v) -> str | None:
    return v if isinstance(v, str) else None


def _text_of(block) -> str:
    if isinstance(block, str):
        return block
    if not isinstance(block, dict):
        return ""
    t = block.get("type")
    if t == "text":
        return _str(block.get("text")) or ""
    if t == "tool_use":
        return f"[tool_use {_str(block.get('name')) or '?'} {json.dumps(block.get('input'), ensure_ascii=False)[:200]}]"
    if t == "tool_result":
        c = block.get("content")
        inner = c if isinstance(c, str) else " ".join(_text_of(x) for x in c) if isinstance(c, list) else ""
        return f"[tool_result {inner[:200]}]"
    if t == "thinking":
        return "[thinking]"
    return f"[{t}]" if isinstance(t, str) else ""


def _slim(e: dict, nbytes: int) -> dict:
    """Only what the chain walk, the cut rule and `list` need; tool output is dropped (T3: dropToolOutput)."""
    m = e.get("message") if isinstance(e.get("message"), dict) else {}
    content = m.get("content")
    blocks = []
    if isinstance(content, list):
        for b in content:
            if isinstance(b, dict):
                blocks.append({"type": b.get("type"), "id": b.get("id"), "tool_use_id": b.get("tool_use_id")})
    preview = (_str(content) if isinstance(content, str)
               else " ".join(_text_of(b) for b in content) if isinstance(content, list) else "")
    out = {k: e.get(k) for k in ("type", "subtype", "uuid", "parentUuid", "isSidechain", "isCompactSummary",
                                 "forkedFrom")}
    out["message"] = {"id": m.get("id"), "stop_reason": m.get("stop_reason"), "role": m.get("role"),
                      "usage": m.get("usage") if isinstance(m.get("usage"), dict) else None, "blocks": blocks}
    out["_preview"] = printable(" ".join(preview.split())[:PREVIEW_CHARS * 3])
    out["_bytes"] = nbytes
    return out


def read_transcript(path: Path | str, live: bool = True) -> list[dict]:
    """Every line as a slim entry. A line that is not a JSON object fails the whole read (Unavailable), except a
    partial final line of a live file, which its writer may still finish."""
    entries: list[dict] = []
    with open_regular(path, MAX_TRANSCRIPT_BYTES) as f:
        pending_error = None
        while True:
            raw = f.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            if len(raw) > MAX_LINE_BYTES:
                raise Unavailable("a transcript line is too long to read")
            if pending_error:                       # a bad line that was not the last one
                raise Unavailable(pending_error)
            if not raw.strip():
                continue
            try:
                e = json.loads(raw)
            except ValueError:
                if live and not raw.endswith(b"\n"):
                    pending_error = "a transcript line is not JSON"
                    continue
                raise Unavailable("a transcript line is not JSON") from None
            if not isinstance(e, dict):
                raise Unavailable("a transcript line is not a JSON object")
            entries.append(_slim(e, len(raw)))
    return entries


def _uuid_of(e: dict) -> str | None:
    return _str(e.get("uuid"))


def is_chain_entry(e: dict) -> bool:
    return _uuid_of(e) is not None and e.get("type") in CHAIN_TYPES and e.get("isSidechain") is not True


def is_compaction_entry(e: dict) -> bool:
    return (e.get("type") == "system" and e.get("subtype") == "compact_boundary") or e.get("isCompactSummary") is True


def is_completed_entry(e: dict) -> bool:
    """A tool result, or an assistant message that ended without calling a tool."""
    m = e["message"]
    if e.get("type") == "user":
        return any(b.get("type") == "tool_result" for b in m["blocks"])
    sr = m.get("stop_reason")
    return e.get("type") == "assistant" and isinstance(sr, str) and sr != "tool_use"


def block_ids(e: dict, kind: str) -> list[str]:
    key = "id" if kind == "tool_use" else "tool_use_id"
    return [b[key] for b in e["message"]["blocks"] if b.get("type") == kind and isinstance(b.get(key), str)]


def message_id_of(e: dict) -> str | None:
    return _str(e["message"].get("id")) if e.get("type") == "assistant" else None


def active_chain(entries: list[dict]) -> list[dict] | None:
    """The active branch from its first entry to the newest, following parentUuid. None if the walk breaks."""
    by_uuid: dict[str, dict] = {}
    head = None
    for e in entries:
        u = _uuid_of(e)
        if u is None or e.get("isSidechain") is True:
            continue
        by_uuid[u] = e
        if is_chain_entry(e):
            head = e
    chain: list[dict] = []
    steps = 0
    e = head
    while e is not None:
        if is_chain_entry(e):
            chain.append(e)
        steps += 1
        if steps > len(by_uuid):
            return None                             # a loop
        parent = e.get("parentUuid")
        if parent is None:
            break
        if not isinstance(parent, str):
            return None
        e = by_uuid.get(parent)
        if e is None:
            return None
    chain.reverse()
    return chain


def safe_cut_points(entries: list[dict], chain: list[dict] | None = None) -> list[str]:
    """Every chain entry the session may be cut at, oldest first (T3 claudeCompactionCutPoint, generalised): every
    tool call up to the cut has its result by then, the entry is completed, it is not the result of one of several
    parallel calls, and no compaction follows it."""
    chain = active_chain(entries) if chain is None else chain
    if chain is None:
        raise Unavailable("the transcript's message chain is broken")
    position = {id(e): i for i, e in enumerate(entries)}
    chain_messages = {m for e in chain if (m := message_id_of(e)) is not None}
    calls_of: dict[str, set[str]] = {}
    for e in entries:
        mid = message_id_of(e)
        if mid is None or e.get("isSidechain") is True:
            continue
        calls_of.setdefault(mid, set()).update(block_ids(e, "tool_use"))
    parallel = {c for ids in calls_of.values() if len(ids) > 1 for c in ids}
    answered: set[str] = set()
    open_calls: set[str] = set()
    read = 0
    cuts: list[str] = []
    for e in chain:
        at = position[id(e)]
        while read <= at:
            seen = entries[read]
            read += 1
            if seen.get("isSidechain") is True:
                continue
            answered.update(block_ids(seen, "tool_result"))
            mid = message_id_of(seen)
            if mid is not None and mid in chain_messages:
                open_calls.update(block_ids(seen, "tool_use"))
        open_calls.update(block_ids(e, "tool_use"))
        open_calls -= answered
        parallel_result = any(c in parallel for c in block_ids(e, "tool_result"))
        if not open_calls and is_completed_entry(e) and not parallel_result:
            cuts.append(_uuid_of(e))
    # T3 compactedAfter: a point with a compaction after it is gone from what claude loads.
    last_compaction = max((i for i, e in enumerate(entries) if is_compaction_entry(e)), default=-1)
    first_at: dict[str, int] = {}
    for i, e in enumerate(entries):
        first_at.setdefault(_uuid_of(e) or "", i)
    return [u for u in cuts if first_at.get(u, -1) > last_compaction]


def newest_cut_point(entries: list[dict]) -> str | None:
    cuts = safe_cut_points(entries)
    return cuts[-1] if cuts else None


# --- turns and fill, for `office context list` ---------------------------------------------------------------------

@dataclass
class Turn:
    id: str
    role: str
    preview: str
    approx_tokens: int
    safe: bool


def turns(entries: list[dict]) -> list[Turn]:
    chain = active_chain(entries)
    if chain is None:
        raise Unavailable("the transcript's message chain is broken")
    safe = set(safe_cut_points(entries, chain))
    out = []
    for e in chain:
        t = e.get("type")
        if t not in ("user", "assistant") and not is_compaction_entry(e):
            continue                                 # attachments and other bookkeeping: not shown, never cut at
        role = "summary" if e.get("isCompactSummary") is True else "compact" if is_compaction_entry(e) else t
        out.append(Turn(_uuid_of(e), role, e["_preview"][:PREVIEW_CHARS], max(1, e["_bytes"] // 4),
                        _uuid_of(e) in safe))
    return out


def _valid_window(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 1000 <= v <= 100_000_000


def _window_tokens(env: dict | None = None, window=None) -> int:
    """The engine's own context_window if set (and sane), else OFFICE_CONTEXT_WINDOW, else the default."""
    if _valid_window(window):
        return window
    raw = (env if env is not None else os.environ).get("OFFICE_CONTEXT_WINDOW", "")
    try:
        v = int(raw)
        return v if 1000 <= v <= 100_000_000 else DEFAULT_WINDOW_TOKENS
    except ValueError:
        return DEFAULT_WINDOW_TOKENS


def context_fill(entries: list[dict], env: dict | None = None, window=None) -> dict:
    """Tokens in context after the newest assistant reply on the chain (its usage: input + cache read + cache write
    + output), against the window. compaction_point and advise_at follow T3's constants [A]."""
    chain = active_chain(entries) or []
    used = None
    for e in reversed(chain):
        u = e["message"].get("usage") if e.get("type") == "assistant" else None
        if isinstance(u, dict):
            parts = [u.get(k) for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
                                        "output_tokens")]
            nums = [p for p in parts if isinstance(p, (int, float)) and not isinstance(p, bool) and
                    math.isfinite(p) and p >= 0]
            if nums:
                used = int(sum(nums))
                break
    window = _window_tokens(env, window)
    point = window - AUTO_COMPACT_RESERVE_TOKENS
    return {"used_tokens": used, "window_tokens": window, "compaction_point": point,
            "advise_at": int(BACKGROUND_START_RATIO * point),
            "fill": None if used is None else round(used / window, 3)}


# --- where the session lives ---------------------------------------------------------------------------------------

def claude_config_dir(env: dict, seat_dir: Path | str, auth: str = "") -> Path:
    """Mirrors office-launch: sub:<name> -> <seat>/home/<name>; else CLAUDE_CONFIG_DIR, else $HOME/.claude."""
    if auth.startswith("sub:"):
        return Path(seat_dir) / "home" / auth[4:]
    if env.get("CLAUDE_CONFIG_DIR"):
        return Path(env["CLAUDE_CONFIG_DIR"])
    return Path(env.get("HOME") or "/nonexistent") / ".claude"


def find_transcript(config_dir: Path | str, session_id: str) -> Path | None:
    if not is_uuid(session_id):
        return None
    hits = []
    for p in (Path(config_dir) / "projects").glob(f"*/{session_id}.jsonl"):
        try:
            hits.append((p.lstat().st_mtime, p))
        except OSError:
            continue
    return max(hits)[1] if hits else None


def write_session(seat_dir: Path | str, info: dict, owner: tuple[int, int] | None = None) -> None:
    """Best effort: tells `office context list` which session is current. The runner never reads it back."""
    try:
        write_json_in(seat_dir, SESSION_NAME, info, owner=owner)
    except OSError:
        pass


def read_session(seat_dir: Path | str) -> dict:
    fd = ctx_dir_fd(seat_dir)
    if fd is None:
        raise Unavailable("no session recorded yet (the runner writes it when a job starts)")
    try:
        with open_regular(SESSION_NAME, MAX_SESSION_BYTES, dir_fd=fd) as f:
            raw = f.read(MAX_SESSION_BYTES + 1)
    finally:
        os.close(fd)
    try:
        d = _strict_json(raw)
    except ValueError:
        raise Unavailable("session.json is malformed") from None
    if not isinstance(d, dict):
        raise Unavailable("session.json is malformed")
    return d


# --- the request ---------------------------------------------------------------------------------------------------

def clean_note(note) -> str:
    """NUL and other control characters (except newline and tab) removed; length checked."""
    if not isinstance(note, str):
        raise RequestError("note must be a string")
    # Control characters (but newline and tab) and lone surrogates go: a surrogate cannot be encoded into argv.
    note = "".join(ch for ch in note if ch in "\n\t" or (ord(ch) >= 32 and ord(ch) != 127
                                                          and not 0xD800 <= ord(ch) <= 0xDFFF))
    note = note.replace(" ", "\n").replace(" ", "\n").strip()
    if len(note) > MAX_NOTE_CHARS:
        raise RequestError(f"note is longer than {MAX_NOTE_CHARS} characters")
    return note


def validate_request(d) -> dict:
    if not isinstance(d, dict):
        raise RequestError("request must be a JSON object")
    extra = set(d) - {"version", "action", "at", "note", "requested_at"}
    if extra:
        raise RequestError(f"unknown keys {sorted(extra)}")
    if d.get("version") != 1:
        raise RequestError("version must be 1")
    action = d.get("action")
    if action not in ACTIONS:
        raise RequestError(f"action must be one of {ACTIONS}")
    at = d.get("at")
    if action == "cut":
        if not is_uuid(at):
            raise RequestError("cut needs --at <message id> (a lowercase UUID from `office context list`)")
    elif at is not None:
        raise RequestError(f"{action} takes no --at")
    return {"version": 1, "action": action, "at": at, "note": clean_note(d.get("note", ""))}


def write_request(seat_dir: Path | str, action: str, at: str | None = None, note: str = "",
                  clock=time.time) -> dict:
    req = validate_request({"version": 1, "action": action, "at": at, "note": note})
    req["requested_at"] = clock()
    try:
        write_json_in(seat_dir, REQUEST_NAME, req)
    except OSError as e:
        raise RequestError(f"cannot write the request: {e}") from None
    return req


def take_request(seat_dir: Path | str) -> tuple[dict | None, str | None]:
    """Consume the pending request: (request, None), (None, reason) for a bad one, or (None, None) for none.
    The file is removed first; if it cannot be removed it is not applied (no loop on a stuck request)."""
    fd = ctx_dir_fd(seat_dir)
    if fd is None:
        return None, None
    try:
        try:
            os.stat(REQUEST_NAME, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None, None
        except OSError as e:
            return None, f"the request file was refused ({e.strerror or e})"
        raw, err = b"", None
        try:
            with open_regular(REQUEST_NAME, MAX_REQUEST_BYTES, dir_fd=fd) as f:
                raw = f.read(MAX_REQUEST_BYTES + 1)
        except Unavailable as e:
            err = str(e)
        try:
            os.unlink(REQUEST_NAME, dir_fd=fd)
        except FileNotFoundError:
            pass
        except OSError as e:
            return None, f"{STUCK} ({e.strerror or e}); ignored"
    finally:
        os.close(fd)
    if err:
        return None, f"the request file was refused: {err}"
    try:
        return validate_request(_strict_json(raw)), None
    except (ValueError, RecursionError) as e:
        return None, f"the request was refused: {e}"


def clear_request(seat_dir: Path | str) -> None:
    fd = ctx_dir_fd(seat_dir)
    if fd is None:
        return
    try:
        os.unlink(REQUEST_NAME, dir_fd=fd)
    except OSError:
        pass
    finally:
        os.close(fd)


# --- forks the runner created (orphan cleanup) ---------------------------------------------------------------------
#
# A cut or compact launches `claude --resume S --fork-session`, which writes a new session. If that launch fails and
# the runner launches again (retry, hung, reset fallback, failover), the first fork is an orphan nobody will resume.
# The runner records each fork it sees created by its own fork launch (the id from that launch's system/init) in
# FORKS_NAME, in the runner's state dir (default: the seat folder) next to runner-state.json; drops the entry once
# the launch ends ok (the fork is then the live session and is kept); and deletes the transcript of an unconfirmed fork when a later launch supersedes
# it, or at the next job start if the runner died first. The fork a job ends on is kept as the record of how it ended.
# The record is seat-writable, so a forged entry can only name a <uuid>.jsonl under the engine's own claude config
# dir, which the seat can delete itself anyway; the directory comes from the engine config, never from the file.

FORKS_NAME = "runner-forks.json"
MAX_FORKS_BYTES = 64 << 10


def read_forks(state_dir: Path | str) -> list[dict]:
    """Entries {session_id, engine}; anything malformed is skipped (an unreadable record just means no cleanup)."""
    try:
        fd = os.open(state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return []
    try:
        with open_regular(FORKS_NAME, MAX_FORKS_BYTES, dir_fd=fd) as f:
            d = _strict_json(f.read(MAX_FORKS_BYTES + 1))
    except (Unavailable, ValueError, RecursionError):
        return []
    finally:
        os.close(fd)
    if not isinstance(d, dict) or not isinstance(d.get("forks"), list):
        return []
    return [x for x in d["forks"] if isinstance(x, dict) and is_uuid(x.get("session_id"))
            and isinstance(x.get("engine"), str)][:256]


def write_forks(state_dir: Path | str, forks: list[dict]) -> None:
    """Atomic, through a directory fd, temp file O_EXCL|O_NOFOLLOW (a planted symlink is replaced, never written
    through). Best effort: an error leaves the old record, which only delays cleanup."""
    try:
        fd = os.open(state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    data = json.dumps({"version": 1, "forks": forks}).encode()
    tmp = f".{FORKS_NAME}.{os.getpid()}.{os.urandom(6).hex()}"
    try:
        wfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o644, dir_fd=fd)
        with os.fdopen(wfd, "wb") as f:
            f.write(data)
        os.replace(tmp, FORKS_NAME, src_dir_fd=fd, dst_dir_fd=fd)
    except OSError:
        try:
            os.unlink(tmp, dir_fd=fd)
        except OSError:
            pass
    finally:
        os.close(fd)


def _open_dir_nofollow(path: str) -> int | None:
    """An fd on an absolute directory, opened one component at a time from / with O_NOFOLLOW: a symlink anywhere on
    the way (planted, or swapped in after a check) is refused rather than followed. None if refused or missing."""
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
    parts = [x for x in os.path.normpath(path).split(os.sep) if x]
    try:
        fd = os.open("/", dflags)
    except OSError:
        return None
    for part in parts:
        try:
            nfd = os.open(part, dflags, dir_fd=fd)
        except OSError:
            os.close(fd)
            return None
        os.close(fd)
        fd = nfd
    return fd


def delete_session(config_dir: Path | str, session_id: str) -> int:
    """Remove <config_dir>/projects/<dir>/<session_id>.jsonl, only regular files, never through a symlink (a
    symlink anywhere on the path to the projects dir, or a symlinked project dir, is refused; every component is
    opened with O_NOFOLLOW, so a swap after a check is refused too). Returns how many files went. Sibling folders
    claude may keep for a session are left alone [A]."""
    if not is_uuid(session_id):
        return 0
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
    pfd = _open_dir_nofollow(os.path.join(os.path.abspath(config_dir), "projects"))
    if pfd is None:
        return 0
    name, n = f"{session_id}.jsonl", 0
    try:
        for sub in os.listdir(pfd):
            try:
                dfd = os.open(sub, dflags, dir_fd=pfd)
            except OSError:
                continue
            try:
                if stat.S_ISREG(os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode):
                    os.unlink(name, dir_fd=dfd)
                    n += 1
            except OSError:
                pass
            finally:
                os.close(dfd)
    finally:
        os.close(pfd)
    return n
