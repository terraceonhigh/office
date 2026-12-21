"""The bench: who the gate knows (principals, justices), court settings, and the gate-held signing key. Stdlib only.

One TOML file on the gate host (OFFICE_BENCH_FILE), never mounted in a seat, read and validated on every use like
the policy directory (no cache, so no missed edits). Anything invalid raises BenchError, and the gate then treats
courts and warrants as unavailable: no warrant matches, no case is opened, gated calls stay with plain approvals.

    [court]
    trial_ttl_s = 86400               # a trial judge has this long to rule (also bounded by the approval's expiry)
    appeal_ttl_s = 259200             # an appellate panel has this long
    panel_size = 3                    # odd
    panel_require_human = true        # at least one human on every appellate panel
    overturn_deny_human_only = true   # a panel that could overturn a deny is humans only
    petition_judge_human = true       # the trial judge on a petition against a deny is a human
    agent_precedent = false           # may an agent judge's ruling set a shape precedent?
    petition_min_reason = 40          # characters; a petition needs a reason
    text_max = 4000

    [[identities]]
    id = "principal"                  # free-form; for an agent, the seat id (jwt.sub)
    kind = "human"                    # human | agent
    tags = ["role:principal", "justice:*"]
    lineage = "principal"             # optional, default = id; a claim by the operator, not verified [A]

Tags: `role:principal` and `role:sysadmin` may issue and revoke warrants, overrule precedent and appeal for the
office side; `justice:<target glob>` makes the identity eligible to judge calls to matching targets.
"""
from __future__ import annotations

import fnmatch
import logging
import os
import re
import stat
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("gate.bench")

ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}")
TAG_RE = re.compile(r"(role:(principal|sysadmin))|(justice:[A-Za-z0-9*?._-]{1,64})")
KINDS = ("human", "agent")
_TOP = {"court", "identities"}
_IDENT = {"id", "kind", "tags", "lineage"}
COURT_DEFAULTS = {"trial_ttl_s": 86400.0, "appeal_ttl_s": 259200.0, "panel_size": 3, "panel_require_human": True,
                  "overturn_deny_human_only": True, "petition_judge_human": True, "agent_precedent": False,
                  "petition_min_reason": 40, "text_max": 4000}
KEY_MIN_BYTES = 32


class BenchError(ValueError):
    """The bench file or the gate key is missing or invalid."""


def norm_id(s) -> str:
    """Identity comparison: case, surrounding space and Unicode width forms ignored (as gate.core._same_id)."""
    return unicodedata.normalize("NFKC", str(s)).strip().casefold()


@dataclass(frozen=True)
class Identity:
    id: str
    kind: str
    tags: frozenset
    lineage: str

    @property
    def human(self) -> bool:
        return self.kind == "human"

    @property
    def principal(self) -> bool:
        return bool({"role:principal", "role:sysadmin"} & self.tags)

    def justice_for(self, target: str) -> bool:
        return any(t.startswith("justice:") and fnmatch.fnmatchcase(target, t[8:]) for t in self.tags)


class Bench:
    def __init__(self, d: dict):
        if not isinstance(d, dict) or set(d) - _TOP:
            raise BenchError(f"bench: unknown keys {sorted(set(d) - _TOP) if isinstance(d, dict) else d!r}")
        court = d.get("court", {})
        if not isinstance(court, dict) or set(court) - set(COURT_DEFAULTS):
            raise BenchError("bench.court: unknown keys")
        c = dict(COURT_DEFAULTS)
        for k, v in court.items():
            want = type(COURT_DEFAULTS[k])
            if want is float:
                if not isinstance(v, (int, float)) or isinstance(v, bool) or not (0 < v < 1e9):
                    raise BenchError(f"bench.court.{k}: must be a positive number")
                v = float(v)
            elif want is int:
                if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                    raise BenchError(f"bench.court.{k}: must be an integer >= 0")
            elif not isinstance(v, bool):
                raise BenchError(f"bench.court.{k}: must be a boolean")
            c[k] = v
        if c["panel_size"] < 1 or c["panel_size"] % 2 == 0:
            raise BenchError("bench.court.panel_size: must be odd and >= 1")
        if not 1 <= c["text_max"] <= 100000 or c["petition_min_reason"] > c["text_max"]:
            raise BenchError("bench.court: text_max must be 1..100000 and >= petition_min_reason")
        self.court = c
        idents = d.get("identities", [])
        if not isinstance(idents, list):
            raise BenchError("bench.identities: must be a list of tables")
        self.identities: dict[str, Identity] = {}
        for i, e in enumerate(idents):
            where = f"identities[{i}]"
            if not isinstance(e, dict) or set(e) - _IDENT:
                raise BenchError(f"{where}: unknown keys")
            iid, kind, tags = e.get("id"), e.get("kind"), e.get("tags", [])
            if not isinstance(iid, str) or not ID_RE.fullmatch(iid):
                raise BenchError(f"{where}.id: must match {ID_RE.pattern}")
            if kind not in KINDS:
                raise BenchError(f"{where}.kind: must be one of {KINDS}")
            if not isinstance(tags, list) or not all(isinstance(t, str) and TAG_RE.fullmatch(t) for t in tags):
                raise BenchError(f"{where}.tags: each must be role:principal, role:sysadmin or justice:<glob>")
            lineage = e.get("lineage", iid)
            if not isinstance(lineage, str) or not ID_RE.fullmatch(lineage):
                raise BenchError(f"{where}.lineage: must match {ID_RE.pattern}")
            if kind == "agent" and {"role:principal", "role:sysadmin"} & set(tags):
                raise BenchError(f"{where}: an agent cannot hold a principal or sysadmin role")
            key = norm_id(iid)
            if key in self.identities:
                raise BenchError(f"{where}.id: duplicate identity {iid!r}")
            self.identities[key] = Identity(iid, kind, frozenset(tags), norm_id(lineage))

    def get(self, ident) -> Identity | None:
        return self.identities.get(norm_id(ident)) if isinstance(ident, str) and ident.strip() else None

    def lineage_of(self, seat: str) -> str:
        i = self.get(seat)
        return i.lineage if i else norm_id(seat)

    def principal(self, ident) -> Identity:
        i = self.get(ident)
        if i is None or not i.principal:
            raise ValueError(f"{ident!r} is not a principal or sysadmin known to the gate")
        return i

    def justices(self, target: str) -> list[Identity]:
        return sorted((i for i in self.identities.values() if i.justice_for(target)), key=lambda i: norm_id(i.id))


def load_bench(path) -> Bench:
    try:
        data = Path(path).read_bytes()
        return Bench(tomllib.loads(data.decode("utf-8")))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise BenchError(f"bench file {path}: {type(e).__name__}: {e}") from None


def read_key(path) -> bytes:
    """The gate's HMAC key: a regular file, not a link, owned by this uid, no group/other bits, >= 32 bytes."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise BenchError(f"gate key {path}: {e.strerror or e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BenchError(f"gate key {path}: not a regular file")
        if st.st_uid != os.geteuid():
            raise BenchError(f"gate key {path}: not owned by the gate user")
        if st.st_mode & 0o077:
            raise BenchError(f"gate key {path}: mode must be 0600 or stricter")
        key = os.read(fd, 4096).strip()
    finally:
        os.close(fd)
    if len(key) < KEY_MIN_BYTES:
        raise BenchError(f"gate key {path}: shorter than {KEY_MIN_BYTES} bytes")
    return key


class FileBench:
    """The production source: re-reads the bench file and the key on every call. Raises BenchError when unusable."""

    def __init__(self, bench_file, key_file):
        self.bench_file, self.key_file = Path(bench_file), Path(key_file)

    def bench(self) -> Bench:
        return load_bench(self.bench_file)

    def key(self) -> bytes:
        return read_key(self.key_file)


class StaticBench:
    """Tests and embedding: a fixed Bench (or dict) and key."""

    def __init__(self, bench, key: bytes):
        self._bench = bench if isinstance(bench, Bench) else Bench(bench)
        self._key = key

    def bench(self) -> Bench:
        return self._bench

    def key(self) -> bytes:
        if len(self._key) < KEY_MIN_BYTES:
            raise BenchError("gate key too short")
        return self._key
