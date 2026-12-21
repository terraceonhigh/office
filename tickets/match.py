"""Which seat takes a ticket: attributes and data class, never a seat named in the ticket.

Eligible = the seat's attrs cover every needs:<attr> AND, for every data class on the ticket, every engine in the
seat's engine array carries at least one of the labels that class requires (read from the seat's runner config with
runner.config.load; a config that does not load makes the seat ineligible). Among the eligible: a free seat first
(nothing queued or running for it here and its runner lock not held), in config order; else the fewest queued.
"""
from __future__ import annotations

import fcntl
import os
import stat
from dataclasses import dataclass

from runner.config import ConfigError as EnginesError
from runner.config import load as load_engines
from runner.run import LOCK_NAME
from tickets.config import ATTR, LABEL, Config, Seat


@dataclass(frozen=True)
class Routing:
    needs: tuple
    classes: tuple
    unknown_classes: tuple


@dataclass(frozen=True)
class Choice:
    seat: str | None
    reason: str = ""


def valid_label(x) -> bool:
    return isinstance(x, str) and bool(LABEL.match(x))


def routing(cfg: Config, labels) -> Routing:
    """needs and data classes from (already attributed) labels; invalid strings are dropped, never normalised."""
    needs, classes, unknown = [], [], []
    for x in labels:
        if not valid_label(x):
            continue
        if x.startswith(cfg.needs_prefix):
            a = x[len(cfg.needs_prefix):]
            if ATTR.match(a):
                needs.append(a)
        elif x.startswith(cfg.data_prefix):
            c = x[len(cfg.data_prefix):]
            (classes if c in cfg.data_classes else unknown).append(c)
    if not classes and not unknown:
        classes = [cfg.default_data_class]
    return Routing(tuple(sorted(set(needs))), tuple(sorted(set(classes))), tuple(sorted(set(unknown))))


def engines_ok(cfg: Config, seat: Seat, classes) -> tuple[bool, str]:
    required = [(c, cfg.data_classes[c]) for c in classes if cfg.data_classes[c]]
    if not required:
        return True, ""
    try:
        engines = load_engines(seat.engines).engines
    except EnginesError:                       # no detail: the reason ends up in a ticket comment (no host paths)
        return False, "engine config does not load"
    for c, any_of in required:
        for e in engines:
            if not set(e.labels) & set(any_of):
                return False, f"engine {e.key} lacks {' or '.join(any_of)} (data class {c})"
    return True, ""


def lock_held(seat_dir: str) -> bool:
    """Probe the runner's flock without creating anything in the seat folder. A missing file is free; a symlink,
    FIFO or anything odd the seat planted counts as busy (it only hurts the seat itself)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.path.join(seat_dir, LOCK_NAME), flags)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return True
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def choose(cfg: Config, r: Routing, load: dict, held=lock_held) -> Choice:
    """load: seat name -> (queued count, running count) from the dedupe state."""
    if r.unknown_classes:
        return Choice(None, f"unknown data class {', '.join(r.unknown_classes)}; nothing runs")
    want = set(r.needs)
    missing = sorted(a for a in want if not any(a in s.attrs for s in cfg.seats))
    if missing:
        return Choice(None, f"no seat has attribute {', '.join(missing)}")
    by_attr = [s for s in cfg.seats if want <= s.attrs]
    if not by_attr:
        return Choice(None, f"no single seat has all of {', '.join(sorted(want))}")
    eligible, why = [], []
    for s in by_attr:
        ok, reason = engines_ok(cfg, s, r.classes)
        if ok:
            eligible.append(s)
        else:
            why.append(f"{s.name}: {reason}")
    if not eligible:
        return Choice(None, f"no seat with {', '.join(sorted(want)) or 'any attributes'} meets data class "
                            f"{', '.join(r.classes)} ({'; '.join(why)})")
    for s in eligible:
        q, running = load.get(s.name, (0, 0))
        if not q and not running and not held(s.state_dir or s.seat_dir):
            return Choice(s.name)
    best = min(eligible, key=lambda s: sum(load.get(s.name, (0, 0))))
    return Choice(best.name)
