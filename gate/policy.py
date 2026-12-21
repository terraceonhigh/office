"""Per-seat policy files (SPEC 3.3). Stdlib only: tomllib, hashlib, json, re.

Validation is strict and fails closed: anything unexpected raises PolicyError, and a policy source
turns that into "no policy", which the gate treats as deny.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("gate.policy")

SEAT_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
MODES = ("allow", "gate", "deny")
MODE_ALIASES = {"ask": "gate"}                    # allow / ask / deny lists: "ask" is the gate's "gate" mode
TYPES = ("string", "number", "integer", "boolean")

_TOP_KEYS = {"seat", "sponsor", "approval_ttl_s", "pending_ttl_s", "tools", "caps"}
_TOOL_KEYS = {"target", "name", "mode", "args", "strict_args", "appealable"}
_ARG_KEYS = {"allow", "allow_pattern", "type", "min", "max", "max_len", "required"}
_CAP_KEYS = {"name", "tools", "sum_arg", "count_max", "max", "window_s"}


class PolicyError(ValueError):
    """The policy file or dict is invalid."""


def _canonical_json(obj) -> bytes:
    # Same encoding as gate.core.canonical_json; duplicated to keep policy free of a core import cycle.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def is_number(v) -> bool:
    """int or float, not bool, finite."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def is_scalar(v) -> bool:
    return isinstance(v, (str, bool, int, float))


@dataclass(frozen=True)
class ArgRule:
    name: str
    allow: tuple | None = None
    allow_pattern: re.Pattern | None = None
    type: str | None = None
    min: float | None = None
    max: float | None = None
    max_len: int | None = None
    required: bool = True


@dataclass(frozen=True)
class ToolRule:
    target: str
    name: str
    mode: str
    args: dict = field(default_factory=dict)       # name -> ArgRule
    strict_args: bool = False
    appealable: bool = False                       # deny only: a seat may petition the court; default absolute


@dataclass(frozen=True)
class Cap:
    name: str
    tools: tuple                                   # "target.tool" or "*"
    window_s: float
    sum_arg: str | None = None
    max: float | None = None
    count_max: int | None = None

    def covers(self, target: str, tool: str) -> bool:
        return "*" in self.tools or f"{target}.{tool}" in self.tools


def _req(d: dict, key: str, where: str):
    if key not in d:
        raise PolicyError(f"{where}: missing {key!r}")
    return d[key]


def _str(v, where: str, *, empty_ok: bool = False) -> str:
    if not isinstance(v, str) or (not empty_ok and not v):
        raise PolicyError(f"{where}: must be a non-empty string")
    return v


def _num(v, where: str, *, positive: bool = False) -> float:
    if not is_number(v):
        raise PolicyError(f"{where}: must be a finite number")
    if positive and v <= 0:
        raise PolicyError(f"{where}: must be > 0")
    return v


def _unknown(d: dict, allowed: set, where: str) -> None:
    if not isinstance(d, dict):
        raise PolicyError(f"{where}: must be a table")
    extra = set(d) - allowed
    if extra:
        raise PolicyError(f"{where}: unknown keys {sorted(map(str, extra))}")


def _arg_rule(name: str, d: Any, where: str) -> ArgRule:
    _unknown(d, _ARG_KEYS, where)
    kw: dict = {"name": name}
    if "allow" in d:
        allow = d["allow"]
        if not isinstance(allow, list) or not allow or not all(is_scalar(x) for x in allow):
            raise PolicyError(f"{where}.allow: must be a non-empty list of scalars")
        if any(isinstance(x, float) and not math.isfinite(x) for x in allow):
            raise PolicyError(f"{where}.allow: non-finite number")
        kw["allow"] = tuple(allow)
    if "allow_pattern" in d:
        pat = _str(d["allow_pattern"], f"{where}.allow_pattern")
        try:
            kw["allow_pattern"] = re.compile(pat)
        except re.error as e:
            raise PolicyError(f"{where}.allow_pattern: bad regex: {e}") from None
    if "type" in d:
        if d["type"] not in TYPES:
            raise PolicyError(f"{where}.type: must be one of {TYPES}")
        kw["type"] = d["type"]
    for k in ("min", "max"):
        if k in d:
            kw[k] = _num(d[k], f"{where}.{k}")
    if "min" in kw and "max" in kw and kw["min"] > kw["max"]:
        raise PolicyError(f"{where}: min > max")
    if "max_len" in d:
        ml = d["max_len"]
        if not isinstance(ml, int) or isinstance(ml, bool) or ml < 0:
            raise PolicyError(f"{where}.max_len: must be an integer >= 0")
        kw["max_len"] = ml
    if "required" in d:
        if not isinstance(d["required"], bool):
            raise PolicyError(f"{where}.required: must be a boolean")
        kw["required"] = d["required"]
    return ArgRule(**kw)


def _tool_rule(i: int, d: Any) -> ToolRule:
    where = f"tools[{i}]"
    _unknown(d, _TOOL_KEYS, where)
    target = _str(_req(d, "target", where), f"{where}.target")
    if target == "office":
        raise PolicyError(f"{where}.target: 'office' is reserved for the seat's channel to the gate")
    name = _str(_req(d, "name", where), f"{where}.name")
    mode = _req(d, "mode", where)
    mode = MODE_ALIASES.get(mode, mode) if isinstance(mode, str) else mode
    if mode not in MODES:
        raise PolicyError(f"{where}.mode: must be one of {MODES}")
    args_in = d.get("args", {})
    if not isinstance(args_in, dict):
        raise PolicyError(f"{where}.args: must be a table")
    args = {}
    for an, ad in args_in.items():
        _str(an, f"{where}.args key")
        args[an] = _arg_rule(an, ad, f"{where}.args.{an}")
    strict = d.get("strict_args", False)
    if not isinstance(strict, bool):
        raise PolicyError(f"{where}.strict_args: must be a boolean")
    appealable = d.get("appealable", False)
    if not isinstance(appealable, bool):
        raise PolicyError(f"{where}.appealable: must be a boolean")
    if appealable and mode != "deny":
        raise PolicyError(f"{where}.appealable: only a deny entry can be appealable")
    return ToolRule(target=target, name=name, mode=mode, args=args, strict_args=strict, appealable=appealable)


def _cap(i: int, d: Any) -> Cap:
    where = f"caps[{i}]"
    _unknown(d, _CAP_KEYS, where)
    name = _str(_req(d, "name", where), f"{where}.name")
    tools = _req(d, "tools", where)
    if not isinstance(tools, list) or not tools:
        raise PolicyError(f"{where}.tools: must be a non-empty list")
    for t in tools:
        if not isinstance(t, str) or not (t == "*" or re.fullmatch(r"[^.\s]+\.[^\s]+", t)):
            raise PolicyError(f"{where}.tools: entries must be 'target.tool' or '*'")
    window = _num(_req(d, "window_s", where), f"{where}.window_s", positive=True)
    has_sum, has_count = "sum_arg" in d, "count_max" in d
    if has_sum == has_count:
        raise PolicyError(f"{where}: needs exactly one of sum_arg and count_max")
    if has_sum:
        sum_arg = _str(d["sum_arg"], f"{where}.sum_arg")
        mx = _num(_req(d, "max", where), f"{where}.max")
        return Cap(name=name, tools=tuple(tools), window_s=window, sum_arg=sum_arg, max=mx)
    if "max" in d:
        raise PolicyError(f"{where}: max goes with sum_arg, not count_max")
    cm = d["count_max"]
    if not isinstance(cm, int) or isinstance(cm, bool) or cm < 0:
        raise PolicyError(f"{where}.count_max: must be an integer >= 0")
    return Cap(name=name, tools=tuple(tools), window_s=window, count_max=cm)


class Policy:
    """One seat's validated policy. Build with Policy.load(path) or Policy.from_dict(d)."""

    def __init__(self, d: dict, version: str):
        _unknown(d, _TOP_KEYS, "policy")
        self.seat = _str(_req(d, "seat", "policy"), "seat")
        if not SEAT_RE.fullmatch(self.seat):
            raise PolicyError("seat: must match [a-z0-9][a-z0-9-]{0,62}")
        self.sponsor = _str(_req(d, "sponsor", "policy"), "sponsor")
        self.approval_ttl_s = _num(d.get("approval_ttl_s", 3600), "approval_ttl_s", positive=True)
        self.pending_ttl_s = _num(d.get("pending_ttl_s", 86400), "pending_ttl_s", positive=True)
        tools_in = d.get("tools", [])
        if not isinstance(tools_in, list):
            raise PolicyError("tools: must be a list of tables")
        self.tools = tuple(_tool_rule(i, t) for i, t in enumerate(tools_in))
        self._rules = {}
        for r in self.tools:
            if (r.target, r.name) in self._rules:
                raise PolicyError(f"tools: duplicate rule for {r.target}.{r.name}")
            self._rules[(r.target, r.name)] = r
        caps_in = d.get("caps", [])
        if not isinstance(caps_in, list):
            raise PolicyError("caps: must be a list of tables")
        self.caps = tuple(_cap(i, c) for i, c in enumerate(caps_in))
        if len({c.name for c in self.caps}) != len(self.caps):
            raise PolicyError("caps: duplicate cap name")
        self.version = version

    def tool(self, target, name) -> ToolRule | None:
        return self._rules.get((target, name))

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        if not isinstance(d, dict):
            raise PolicyError("policy: must be a table")
        try:
            version = hashlib.sha256(_canonical_json(d)).hexdigest()
        except (TypeError, ValueError) as e:
            raise PolicyError(f"policy: not serialisable: {e}") from None
        return cls(d, version)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Policy":
        try:
            d = tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
            raise PolicyError(f"policy: bad TOML: {e}") from None
        return cls(d, hashlib.sha256(data).hexdigest())

    @classmethod
    def load(cls, path) -> "Policy":
        return cls.from_bytes(Path(path).read_bytes())

    def __repr__(self) -> str:
        return f"Policy(seat={self.seat!r}, version={self.version[:12]})"


class StaticPolicySource:
    """In-memory seat -> Policy mapping (tests, embedding). Plain class: tests replace .get."""

    def __init__(self, policies: dict | None = None):
        self.policies = dict(policies or {})

    def get(self, actor):
        return self.policies.get(actor)

    def set(self, seat, policy) -> None:
        self.policies[seat] = policy


class DirPolicySource:
    """policies/<seat>.toml, read and hashed on EVERY get(): no cache, so no missed edits."""

    def __init__(self, directory):
        self.directory = Path(directory)

    def get(self, actor):
        if not isinstance(actor, str) or not SEAT_RE.fullmatch(actor):
            return None
        path = self.directory / f"{actor}.toml"
        try:
            return Policy.load(path)
        except FileNotFoundError:
            return None
        except (OSError, PolicyError) as e:
            log.warning("policy for seat %s unusable, denying: %s", actor, e)
            return None
