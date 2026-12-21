"""The adapter's own state: one JSON file under state_dir (never in a seat folder), changed only inside tx().

    {"version": 1,
     "tickets":    {"<key>": {"seat", "status": "queued"|"running", "again": bool, "owner": [pid, nonce],
                              "since": ts, "job": {...}}},
     "vouched":    {"<key>": ["needs:x", ...]},      # routing labels a dispatcher added (label provenance)
     "deliveries": ["<webhook delivery id>", ...]}   # recent ids, to drop replays

tx() holds a threading.Lock (handler threads) and an fcntl.flock on state_dir/tickets.lock (other processes), reads
the file, yields it, and writes it back atomically. A malformed file raises StoreError: fail closed, nothing runs.
An entry whose owner process is gone is stale and counts as absent (pid reuse could keep one alive: open issue).
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

VERSION = 1
MAX_VOUCHED_KEYS = 5000
MAX_VOUCHED_LABELS = 64
MAX_DELIVERIES = 2000
MAX_STATE_BYTES = 64 << 20


class StoreError(RuntimeError):
    pass


def _alive(pid) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class Store:
    def __init__(self, state_dir: str | Path, lock_timeout_s: float = 10.0):
        self.dir = Path(state_dir)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(self.dir)
        if not stat.S_ISDIR(st.st_mode):
            raise StoreError(f"{self.dir} is not a directory (or is a symlink)")
        self.path = self.dir / "tickets.json"
        self.lock_path = self.dir / "tickets.lock"
        self.owner = [os.getpid(), os.urandom(8).hex()]
        self.lock_timeout_s = lock_timeout_s
        self._t = threading.Lock()

    def is_stale(self, entry: dict) -> bool:
        o = entry.get("owner")
        if not (isinstance(o, list) and len(o) == 2):
            return True
        if o == self.owner:
            return False
        if o[0] == self.owner[0]:          # same pid, another incarnation (e.g. a restarted container)
            return True
        return not _alive(o[0])

    def _load(self) -> dict:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return {"version": VERSION, "tickets": {}, "vouched": {}, "deliveries": []}
        except OSError as e:
            raise StoreError(f"cannot open {self.path}: {e.strerror or e}") from None
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise StoreError(f"{self.path} is not a regular file")
            raw = f.read(MAX_STATE_BYTES + 1)
        try:
            d = json.loads(raw)
            ok = (isinstance(d, dict) and d.get("version") == VERSION and isinstance(d.get("tickets"), dict)
                  and isinstance(d.get("vouched"), dict) and isinstance(d.get("deliveries"), list)
                  and len(raw) <= MAX_STATE_BYTES
                  and all(isinstance(v, dict) for v in d["tickets"].values()))
        except (ValueError, RecursionError):
            ok = False
        if not ok:
            raise StoreError(f"{self.path} is malformed; fix or remove it")
        return d

    def _save(self, d: dict) -> None:
        if len(d["vouched"]) > MAX_VOUCHED_KEYS:                       # oldest first (insertion order)
            for k in list(d["vouched"])[: len(d["vouched"]) - MAX_VOUCHED_KEYS]:
                if k not in d["tickets"]:
                    del d["vouched"][k]
        d["deliveries"] = d["deliveries"][-MAX_DELIVERIES:]
        data = json.dumps(d, ensure_ascii=True, separators=(",", ":")).encode()
        fd, tmp = tempfile.mkstemp(prefix=".tickets.", dir=self.dir)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @contextmanager
    def tx(self):
        with self._t:
            fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                deadline = time.monotonic() + self.lock_timeout_s
                while True:                                  # bounded: never wait forever on another process
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as e:
                        if e.errno not in (errno.EWOULDBLOCK, errno.EAGAIN) or time.monotonic() > deadline:
                            raise StoreError("the state lock is held too long") from None
                        time.sleep(0.01)
                d = self._load()
                yield d
                self._save(d)
            finally:
                os.close(fd)                                 # releases the flock

    # --- helpers, called inside tx() -------------------------------------------------------------------------------

    def live(self, d: dict, key: str) -> dict | None:
        e = d["tickets"].get(key)
        if e is None or self.is_stale(e):
            return None
        return e

    def load_by_seat(self, d: dict) -> dict:
        out: dict = {}
        for e in d["tickets"].values():
            if self.is_stale(e) or not isinstance(e.get("seat"), str):
                continue
            q, r = out.get(e["seat"], (0, 0))
            out[e["seat"]] = (q + (e.get("status") == "queued"), r + (e.get("status") == "running"))
            nxt = e.get("next") if e.get("again") else None
            if isinstance(nxt, dict) and isinstance(nxt.get("seat"), str):
                q, r = out.get(nxt["seat"], (0, 0))
                out[nxt["seat"]] = (q + 1, r)
        return out

    def claim(self, d: dict, key: str, seat: str, job: dict, now: float) -> str:
        """new: queued for `seat`. again: it is running, so it runs once more after (with this job). dup: nothing."""
        e = self.live(d, key)
        if e is None:
            d["tickets"][key] = {"seat": seat, "status": "queued", "again": False, "owner": self.owner,
                                 "since": now, "job": job}
            return "new"
        if e.get("status") == "running" and not e.get("again"):
            e["again"], e["next"] = True, {"seat": seat, "job": job}
            return "again"
        return "dup"

    def vouch(self, d: dict, key: str, labels) -> list:
        cur = [x for x in d["vouched"].pop(key, []) if isinstance(x, str)]
        for x in labels:
            if x not in cur:
                cur.append(x)
        d["vouched"][key] = cur[-MAX_VOUCHED_LABELS:]                 # re-inserted: newest last
        return d["vouched"][key]

    def seen(self, d: dict, delivery: str | None) -> bool:
        if not delivery:
            return False
        if delivery in d["deliveries"]:
            return True
        d["deliveries"].append(delivery)
        return False
