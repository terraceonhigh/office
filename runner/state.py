"""Per-engine runner state: a small JSON file in the seat folder, written atomically.

    {"version": 1, "engines": {"<engine key>": {"cooldown_until": 1767225600.0 | null,
                                                "last_error": {"class", "detail", "at"} | null}}}

An unreadable or malformed file raises StateError (fail closed: the runner stops rather than treat every engine as
usable). A missing file is an empty state.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

VERSION = 1


class StateError(RuntimeError):
    pass


class State:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.engines: dict[str, dict] = {}
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return
        except OSError as e:
            raise StateError(f"cannot read {self.path}: {e}") from e
        try:
            d = json.loads(raw)
            if not (isinstance(d, dict) and d.get("version") == VERSION and isinstance(d.get("engines"), dict)):
                raise ValueError("bad shape")
            for k, v in d["engines"].items():
                cu = v.get("cooldown_until") if isinstance(v, dict) else "x"
                if cu is not None and (isinstance(cu, bool) or not isinstance(cu, (int, float))):
                    raise ValueError(f"bad cooldown_until for {k}")
        except ValueError as e:
            raise StateError(f"{self.path} is malformed ({e}); fix or remove it") from e
        self.engines = d["engines"]

    def cooldown_until(self, key: str) -> float:
        return float(self.engines.get(key, {}).get("cooldown_until") or 0)

    def set_cooldown(self, key: str, until: float) -> None:
        e = self.engines.setdefault(key, {})
        e["cooldown_until"] = max(float(until), self.cooldown_until(key))

    def set_error(self, key: str, cls: str, detail: str, at: float) -> None:
        self.engines.setdefault(key, {})["last_error"] = {"class": cls, "detail": detail[:500], "at": at}

    def save(self) -> None:
        data = json.dumps({"version": VERSION, "engines": self.engines}, indent=1, sort_keys=True).encode()
        d = self.path.parent
        fd, tmp = tempfile.mkstemp(prefix=f".{self.path.name}.", dir=d)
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
        try:
            dfd = os.open(d, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
