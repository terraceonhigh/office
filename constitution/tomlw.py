"""A small, deterministic TOML writer for the shapes Office renders (stdlib has a reader, tomllib, but no writer).

Supported: str, int, float, bool, lists, dicts. Datetimes are not (nothing Office renders uses them). Output depends
only on the input's values and key order, so rendering the same office.toml twice gives the same bytes, and a policy
file's version (the sha256 of its bytes) is stable across rebuilds. Tested as tomllib.loads(dumps(d)) == d.
"""
from __future__ import annotations

import math
import re

_BARE = re.compile(r"[A-Za-z0-9_-]+")
_ESC = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r", '"': '\\"', "\\": "\\\\"}


class TomlWriteError(ValueError):
    pass


def _str(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if ch in _ESC:
            out.append(_ESC[ch])
        elif o < 0x20 or o == 0x7F:
            out.append(f"\\u{o:04x}")
        elif 0xD800 <= o <= 0xDFFF:
            raise TomlWriteError("a lone surrogate cannot be written to TOML")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _key(k) -> str:
    if not isinstance(k, str):
        raise TomlWriteError(f"keys must be strings, not {type(k).__name__}")
    return k if _BARE.fullmatch(k) else _str(k)


def _val(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if math.isnan(v):
            return "nan"
        if math.isinf(v):
            return "inf" if v > 0 else "-inf"
        r = repr(v)
        return r if any(c in r for c in ".eE") else r + ".0"
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_val(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{_key(k)} = {_val(x)}" for k, x in v.items()) + "}"
    raise TomlWriteError(f"cannot write {type(v).__name__} to TOML")


def _is_aot(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, dict) for x in v)


def _table(d: dict, path: list, out: list) -> None:
    for k, v in d.items():
        if not isinstance(v, dict) and not _is_aot(v):
            out.append(f"{_key(k)} = {_val(v)}")
    for k, v in d.items():
        if isinstance(v, dict):
            p = path + [k]
            if not v or not all(isinstance(x, dict) or _is_aot(x) for x in v.values()):
                if out:                       # (a table holding only sub-tables needs no header of its own)
                    out.append("")
                out.append("[" + ".".join(_key(x) for x in p) + "]")
            _table(v, p, out)
        elif _is_aot(v):
            p = path + [k]
            for item in v:
                if out:
                    out.append("")
                out.append("[[" + ".".join(_key(x) for x in p) + "]]")
                _table(item, p, out)


def dumps(d: dict) -> str:
    if not isinstance(d, dict):
        raise TomlWriteError("the top level must be a table")
    out: list = []
    _table(d, [], out)
    return "\n".join(out) + "\n"
