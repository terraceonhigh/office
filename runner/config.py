"""Seat engine config: ONE ordered array per seat (decided by the principal). DESIGN.md section 9.

    requires = ["zdr"]                 # optional seat-level required labels
    [[engines]]
    harness = "codex"                  # codex | claude | opencode | agy
    model = "gpt-6-sol"
    effort = "low"                     # optional
    auth = "sub:codex-main"            # sub:<login-dir-name> | key:<key-name> | none
    labels = ["zdr"]                   # the sysadmin's claims; Office does not verify them
    context_window = 1000000           # optional, tokens; `office context list` measures fill against it

Load-time checks, fail closed (the config does not load, ConfigError):
  schema   unknown keys, wrong types, empty engine list, duplicate engines;
  (1)      every engine carries every label in `requires`;
  (2)      a `sub:` auth uses its vendor's own harness: sub:codex* only with codex, sub:claude* only with
           claude, sub:agy* only with agy (Google's Antigravity CLI, which runs on nothing but its own login, so an
           agy engine must be sub:agy*); opencode never takes a sub; at most one sub login per vendor (DESIGN 9: Office never
           rotates accounts of one vendor; the same login with several models is fine).
The runner has no compliance logic beyond this: it walks the array in order.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

HARNESSES = ("claude", "codex", "opencode", "agy")
SUB_HARNESS = {"codex": "codex", "claude": "claude", "agy": "agy"}       # sub:<name>: name prefix -> the only harness allowed
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_AUTH = re.compile(rf"^(?:(?P<kind>sub|key):(?P<name>{_NAME})|none)$")
_LABEL = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_EFFORT = re.compile(r"^[a-z]{1,16}$")                      # office-launch accepts lowercase letters only
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
TOP_KEYS = {"requires", "engines"}
ENGINE_KEYS = {"harness", "model", "effort", "auth", "labels", "context_window"}
WINDOW_MIN, WINDOW_MAX = 1000, 100_000_000


class ConfigError(ValueError):
    """The engine config is invalid; it does not load."""


@dataclass(frozen=True)
class Engine:
    harness: str
    model: str
    auth: str
    effort: str | None = None
    labels: tuple[str, ...] = ()
    context_window: int | None = None          # not part of key: adding it must not reset cooldowns

    @property
    def key(self) -> str:
        """Stable id for the state file (not the array index, so reordering keeps cooldowns)."""
        return f"{self.harness}/{self.model}/{self.effort or '-'}/{self.auth}"


@dataclass(frozen=True)
class SeatEngines:
    engines: tuple[Engine, ...]
    requires: tuple[str, ...] = field(default=())


def _labels(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(x, str) and _LABEL.match(x) for x in value):
        raise ConfigError(f"{where}: must be a list of labels matching {_LABEL.pattern}")
    return tuple(value)


def _engine(i: int, d) -> Engine:
    where = f"engines[{i}]"
    if not isinstance(d, dict):
        raise ConfigError(f"{where}: must be a table")
    unknown = set(d) - ENGINE_KEYS
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    harness, model, auth = d.get("harness"), d.get("model"), d.get("auth")
    if harness not in HARNESSES:
        raise ConfigError(f"{where}: harness must be one of {HARNESSES}")
    if not isinstance(model, str) or not _MODEL.match(model):
        raise ConfigError(f"{where}: model is required and must match {_MODEL.pattern}")
    effort = d.get("effort")
    if effort is not None and (not isinstance(effort, str) or not _EFFORT.match(effort)):
        raise ConfigError(f"{where}: effort must be lowercase letters")
    m = _AUTH.match(auth) if isinstance(auth, str) else None
    if not m:
        raise ConfigError(f"{where}: auth must be sub:<login-dir-name>, key:<key-name> or none")
    if m["kind"] == "sub":                                                        # check (2)
        vendor = next((v for v in SUB_HARNESS if m["name"].startswith(v)), None)
        if vendor is None or SUB_HARNESS[vendor] != harness:
            raise ConfigError(f"{where}: auth {auth!r} is a subscription login; it may only run in its vendor's "
                              f"own harness (sub:codex* with codex, sub:claude* with claude, sub:agy* with agy; "
                              f"opencode never)")
    if harness == "agy" and not (m["kind"] == "sub" and m["name"].startswith("agy")):
        raise ConfigError(f"{where}: harness agy runs only on its own Google login: auth must be sub:agy*")
    window = d.get("context_window")
    if window is not None and (isinstance(window, bool) or not isinstance(window, int)
                               or not WINDOW_MIN <= window <= WINDOW_MAX):
        raise ConfigError(f"{where}: context_window must be an integer from {WINDOW_MIN} to {WINDOW_MAX}")
    return Engine(harness, model, auth, effort, _labels(d.get("labels", []), f"{where}.labels"), window)


def from_dict(d) -> SeatEngines:
    if not isinstance(d, dict):
        raise ConfigError("config must be a table")
    unknown = set(d) - TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown keys {sorted(unknown)}")
    requires = _labels(d.get("requires", []), "requires")
    raw = d.get("engines")
    if not isinstance(raw, list) or not raw:
        raise ConfigError("engines: must be a non-empty array of tables")
    engines = tuple(_engine(i, e) for i, e in enumerate(raw))
    keys = [e.key for e in engines]
    if len(set(keys)) != len(keys):
        raise ConfigError("engines: duplicate entry (same harness, model, effort and auth)")
    subs: dict[str, str] = {}                                                     # check (2): no account rotation
    for i, e in enumerate(engines):
        if e.auth.startswith("sub:") and subs.setdefault(e.harness, e.auth) != e.auth:
            raise ConfigError(f"engines[{i}]: a second {e.harness} subscription login ({e.auth}, after "
                              f"{subs[e.harness]}); Office never rotates accounts of one vendor")
    for i, e in enumerate(engines):                                               # check (1)
        missing = [r for r in requires if r not in e.labels]
        if missing:
            raise ConfigError(f"engines[{i}] ({e.key}) lacks required labels {missing}")
    return SeatEngines(engines, requires)


def load(path: Path | str) -> SeatEngines:
    try:
        with open(path, "rb") as f:
            d = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"cannot load {path}: {e}") from e
    return from_dict(d)
