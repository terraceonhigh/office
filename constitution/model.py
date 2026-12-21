"""office.toml: the one declarative file (the constitution) and its renderer. Stdlib only.

office.toml declares everything the per-piece configs hold, and render() turns it into exactly those files:

    policies/<seat>.toml     the gate's seat policies (SPEC 3.3)             <- [seats.<seat>] sponsor, ttls, tools, caps
    bench.toml               the gate's bench (SPEC 3.7)                     <- [court] [[identities]] [[courts]] ...
    agentgateway.json        the gateway config, rules from cel_rules()      <- [gateway]
    engines/<seat>.toml      the runner's engine array (SPEC 9)              <- [seats.<seat>] engines, requires
    tickets.toml             the ticket adapter config, [[seats]] rendered   <- [tickets] + [seats.<seat>.tickets]
    briefs/<seat>.md         a copy of the seat's brief                      <- [seats.<seat>] brief (a path)

Validation is not duplicated here: every rendered piece is loaded by its own loader (Policy.from_bytes, Bench,
runner.config.from_dict, tickets.config.from_dict) and the gateway config is checked by deploy.check_config.check
with the bench, which also refuses a bench that leaves an ask-list or appealable deny entry without a court. Any
problem raises ModelError and nothing is written. This module only checks the shape of office.toml itself and the
[constitution] section, which no other loader knows.

Without an office.toml nothing changes: the hand-written files keep working exactly as before.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import stat
import tomllib
from pathlib import Path

from gate.bench import AMENDMENT, AUTONOMY_ACK, Bench, BenchError, norm_id
from gate.policy import SEAT_RE, Policy, PolicyError

from . import ed25519
from .tomlw import dumps

TOP = {"constitution", "seats", "gateway", "tickets", "deploy",
       "court", "identities", "tiers", "classes", "conflicts", "courts", "autonomy_acknowledged"}
BENCH_KEYS = ("autonomy_acknowledged", "court", "identities", "tiers", "classes", "conflicts", "courts")
SEAT_KEYS = {"brief", "attrs", "engines", "requires", "sponsor", "approval_ttl_s", "pending_ttl_s", "tools", "caps",
             "tickets"}
POLICY_KEYS = ("sponsor", "approval_ttl_s", "pending_ttl_s", "tools", "caps")
CONST_KEYS = {"amendment_court", "ordinary_quorum", "entrenched_court", "entrenched_quorum", "entrenched",
              "sovereign", "root_key", "agents_may_amend", "autonomy_acknowledged", "ttl_s", "ruling_ttl_s"}
AGENTS_MAY_AMEND = ("none", "ordinary", "all")
DEPLOY_KEYS = {"current", "reload"}
RELOAD_KEYS = {"gateway", "seat", "tickets"}
_ATTR = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_FRACTION = re.compile(r"^([1-9][0-9]?)/([1-9][0-9]?)$")
BRIEF_MAX = 1 << 20
# Entrenched by construction (constitution/diff.py adds the resolved sovereignty paths): never removable. Besides who
# holds power, this covers what makes a host run a command: deploy.reload (run by office-gen after a switch) and the
# ticket adapter's runner argv and paths (run by the adapter for every job).
MANDATORY_ENTRENCHED = ("constitution", "sovereignty", "autonomy_acknowledged", "deploy", "tickets",
                        "seats.*.tickets")


class ModelError(ValueError):
    """office.toml is invalid, or a piece rendered from it does not pass its own loader."""


def load_toml(path) -> tuple[dict, bytes]:
    data = read_regular(path, 4 << 20)
    try:
        return tomllib.loads(data.decode("utf-8")), data
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ModelError(f"{path}: bad TOML: {e}") from None


def read_regular(path, limit: int) -> bytes:
    """A regular file, never through a symlink in its last component, at most *limit* bytes."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise ModelError(f"{path}: {e.strerror or e}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ModelError(f"{path}: not a regular file")
        if st.st_size > limit:
            raise ModelError(f"{path}: larger than {limit} bytes")
        chunks, n = [], 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
            n += len(b)
            if n > limit:
                raise ModelError(f"{path}: larger than {limit} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


# ---- the constitution ------------------------------------------------------------------------------------------ #
def _quorum_spec(v, where):
    if v == "majority":
        return v
    if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
        return v
    if isinstance(v, str):
        m = _FRACTION.fullmatch(v)
        if m and 0 < int(m[1]) <= int(m[2]):
            return v
    raise ModelError(f"{where}: \"majority\", a fraction like \"2/3\", or an integer >= 1")


def quorum_of(spec, n: int) -> int:
    """The number of ayes a quorum spec needs out of n binding members."""
    if spec == "majority":
        return n // 2 + 1
    if isinstance(spec, int):
        return spec
    a, b = map(int, spec.split("/"))
    return max(1, math.ceil(n * a / b))


def check_constitution(c, bench: Bench) -> dict:
    """The [constitution] section against the bench it governs. Returns it with defaults filled in."""
    if not isinstance(c, dict) or set(c) - CONST_KEYS:
        raise ModelError(f"constitution: unknown keys {sorted(set(c) - CONST_KEYS) if isinstance(c, dict) else c!r}")
    out = dict(c)
    ac = c.get("amendment_court")
    if not isinstance(ac, str) or ac not in bench.courts or bench.courts[ac]["legacy"]:
        raise ModelError("constitution.amendment_court: the name of a [[courts]] entry (the court graph is required)")
    ec = c.get("entrenched_court", ac)
    if not isinstance(ec, str) or ec not in bench.courts or bench.courts[ec]["legacy"]:
        raise ModelError("constitution.entrenched_court: the name of a [[courts]] entry")
    for name in {ac, ec}:
        if f"class:{AMENDMENT}" not in bench.courts[name]["jurisdiction"]:
            raise ModelError(f"court {name}: hears amendments, so its jurisdiction must list class:{AMENDMENT}")
    out["entrenched_court"] = ec
    out["ordinary_quorum"] = _quorum_spec(c.get("ordinary_quorum", "majority"), "constitution.ordinary_quorum")
    out["entrenched_quorum"] = _quorum_spec(c.get("entrenched_quorum", "2/3"), "constitution.entrenched_quorum")
    ent = c.get("entrenched", [])
    if not isinstance(ent, list) or not all(isinstance(x, str) and re.fullmatch(r"[^\s]{1,200}", x) for x in ent):
        raise ModelError("constitution.entrenched: a list of office.toml paths (globs over the diff's dotted paths)")
    out["entrenched"] = list(ent)
    ama = c.get("agents_may_amend", "none")
    if ama not in AGENTS_MAY_AMEND:
        raise ModelError(f"constitution.agents_may_amend: one of {AGENTS_MAY_AMEND}")
    out["agents_may_amend"] = ama
    ack = c.get("autonomy_acknowledged")
    if ack is not None and ack != AUTONOMY_ACK:
        raise ModelError(f"constitution.autonomy_acknowledged: must be exactly {AUTONOMY_ACK!r}")
    if ama != "none" and (ack != AUTONOMY_ACK or bench.autonomy_ack != AUTONOMY_ACK):
        raise ModelError("constitution.agents_may_amend: agent votes on amendments need autonomy_acknowledged = "
                         f"{AUTONOMY_ACK!r} both in [constitution] and at the top of the file (fully autonomous "
                         "mode)")
    sov = c.get("sovereign")
    if not isinstance(sov, dict) or set(sov) - {"members", "quorum"}:
        raise ModelError("constitution.sovereign: a table {members = [identity ids], quorum = N}")
    mem = sov.get("members")
    if not isinstance(mem, list) or not mem or not all(isinstance(m, str) for m in mem):
        raise ModelError("constitution.sovereign.members: a non-empty list of identity ids")
    if len({norm_id(m) for m in mem}) != len(mem):
        raise ModelError("constitution.sovereign.members: duplicate member")
    for m in mem:
        i = bench.get(m)
        if i is None:
            raise ModelError(f"constitution.sovereign.members: {m!r} is not an identity")
        if not i.human and ama != "all":
            raise ModelError(f"constitution.sovereign.members: {m!r} is an agent; an agent is sovereign only with "
                             "agents_may_amend = \"all\" (fully autonomous mode)")
    on_court = {norm_id(i.id) for i in bench.members(ec, "office")}
    off = [m for m in mem if norm_id(m) not in on_court]
    if off:
        raise ModelError(f"constitution.sovereign.members: {off} must sit on the entrenched court {ec!r}: the "
                         "sovereign acts on entrenched clauses through that court")
    q = sov.get("quorum", len(mem) // 2 + 1)
    if not isinstance(q, int) or isinstance(q, bool) or not 1 <= q <= len(mem):
        raise ModelError(f"constitution.sovereign.quorum: an integer from 1 to {len(mem)}")
    out["sovereign"] = {"members": list(mem), "quorum": q}
    rk = c.get("root_key")
    if not isinstance(rk, str) or not re.fullmatch(r"ed25519:[0-9a-f]{64}", rk):
        raise ModelError("constitution.root_key: ed25519:<64 lowercase hex> (the offline root public key)")
    try:
        ed25519.parse_public(rk)
    except ed25519.Ed25519Error as e:
        raise ModelError(f"constitution.root_key: {e}") from None
    for k, dflt in (("ttl_s", 7 * 86400), ("ruling_ttl_s", 7 * 86400)):
        v = c.get(k, dflt)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 < v < 1e9:
            raise ModelError(f"constitution.{k}: seconds > 0")
        out[k] = float(v)
    return out


# ---- render ---------------------------------------------------------------------------------------------------- #
def _seat(name, s, where):
    if not isinstance(name, str) or not SEAT_RE.fullmatch(name):
        raise ModelError(f"{where}: seat names match {SEAT_RE.pattern}")
    if not isinstance(s, dict) or set(s) - SEAT_KEYS:
        raise ModelError(f"{where}: unknown keys {sorted(set(s) - SEAT_KEYS) if isinstance(s, dict) else s!r}")
    attrs = s.get("attrs", [])
    if not isinstance(attrs, list) or not all(isinstance(a, str) and _ATTR.match(a) for a in attrs):
        raise ModelError(f"{where}.attrs: a list of attributes matching {_ATTR.pattern}")
    if "brief" in s and (not isinstance(s["brief"], str) or not s["brief"]):
        raise ModelError(f"{where}.brief: a path relative to office.toml")
    if "tickets" in s and not isinstance(s["tickets"], dict):
        raise ModelError(f"{where}.tickets: a table (the adapter's per-seat entry, without name and attrs)")
    if "tickets" in s and {"name", "attrs"} & set(s["tickets"]):
        raise ModelError(f"{where}.tickets: name and attrs come from the seat itself")


def _brief(base: Path, rel: str, where: str) -> bytes:
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise ModelError(f"{where}: a relative path inside the office.toml directory, without '..'")
    cur = base
    for part in p.parts[:-1]:            # no symlinked directories on the way either
        cur = cur / part
        try:
            if not stat.S_ISDIR(os.lstat(cur).st_mode):
                raise ModelError(f"{where}: {cur} is not a plain directory")
        except OSError as e:
            raise ModelError(f"{where}: {e.strerror or e}") from None
    return read_regular(base / p, BRIEF_MAX)


def bench_dict(doc: dict) -> dict | None:
    d = {k: copy.deepcopy(doc[k]) for k in BENCH_KEYS if k in doc}
    return d or None


def render(doc: dict, *, base_dir=None) -> dict[str, bytes]:
    """office.toml (parsed) -> {relative path: bytes}. Raises ModelError; every piece passed its own loader."""
    # local imports: the deploy, runner and tickets packages are only needed when rendering
    from deploy.check_config import cel_rules, check
    from runner import config as runner_config
    from tickets import config as tickets_config

    if not isinstance(doc, dict) or set(doc) - TOP:
        raise ModelError(f"office.toml: unknown keys {sorted(set(doc) - TOP) if isinstance(doc, dict) else doc!r}")
    base = Path(base_dir) if base_dir is not None else None
    files: dict[str, bytes] = {}
    seats = doc.get("seats", {})
    if not isinstance(seats, dict) or not seats:
        raise ModelError("seats: a non-empty table of [seats.<name>]")
    policies = {}
    for name, s in seats.items():
        where = f"seats.{name}"
        _seat(name, s, where)
        pol = {"seat": name, **{k: copy.deepcopy(s[k]) for k in POLICY_KEYS if k in s}}
        data = dumps(pol).encode()
        try:
            policies[name] = Policy.from_bytes(data)
        except PolicyError as e:
            raise ModelError(f"{where}: policy: {e}") from None
        files[f"policies/{name}.toml"] = data
        if "engines" in s or "requires" in s:
            eng = {k: copy.deepcopy(s[k]) for k in ("requires", "engines") if k in s}
            data = dumps(eng).encode()
            try:
                runner_config.from_dict(tomllib.loads(data.decode()))
            except runner_config.ConfigError as e:
                raise ModelError(f"{where}: engines: {e}") from None
            files[f"engines/{name}.toml"] = data
        if "brief" in s:
            if base is None:
                raise ModelError(f"{where}.brief: rendering a brief needs the office.toml directory")
            files[f"briefs/{name}.md"] = _brief(base, s["brief"], f"{where}.brief")
    bench = None
    bd = bench_dict(doc)
    if bd is not None:
        data = dumps(bd).encode()
        try:
            bench = Bench(tomllib.loads(data.decode()))
        except BenchError as e:
            raise ModelError(f"bench: {e}") from None
        files["bench.toml"] = data
    if "constitution" in doc:
        if bench is None:
            raise ModelError("constitution: needs a bench ([[identities]] and [[courts]])")
        check_constitution(doc["constitution"], bench)
    if bench is not None:
        unc = bench.uncovered(policies)
        if unc:
            raise ModelError("bench: " + "; ".join(unc))
    if "gateway" in doc:
        gw = copy.deepcopy(doc["gateway"])
        if not isinstance(gw, dict):
            raise ModelError("gateway: a table (the agentgateway config, without mcpAuthorization.rules)")
        pols = gw.setdefault("mcp", {}).setdefault("policies", {}) if isinstance(gw.get("mcp", {}), dict) else None
        if not isinstance(pols, dict):
            raise ModelError("gateway.mcp.policies: a table")
        authz = pols.setdefault("mcpAuthorization", {})
        if not isinstance(authz, dict) or "rules" in authz:
            raise ModelError("gateway.mcp.policies.mcpAuthorization.rules: rendered from the seats; leave it out")
        authz["rules"] = cel_rules(policies, bench)
        problems = check(gw, policies, bench)
        if problems:
            raise ModelError("gateway: " + "; ".join(problems))
        files["agentgateway.json"] = (json.dumps(gw, indent=2, ensure_ascii=False) + "\n").encode()
    if "tickets" in doc:
        t = copy.deepcopy(doc["tickets"])
        if not isinstance(t, dict) or "seats" in t:
            raise ModelError("tickets: a table (the adapter config); its [[seats]] are rendered from the seats")
        current = _deploy(doc).get("current")
        rows = []
        for name, s in seats.items():
            if "tickets" not in s:
                continue
            row = {"name": name, "attrs": list(s.get("attrs", [])), **copy.deepcopy(s["tickets"])}
            if "engines" not in row:
                if not current:
                    raise ModelError(f"seats.{name}.tickets.engines: give a path, or set deploy.current")
                row["engines"] = f"{current.rstrip('/')}/engines/{name}.toml"
            rows.append(row)
        if not rows:
            raise ModelError("tickets: no seat has a [seats.<name>.tickets] table")
        t["seats"] = rows
        data = dumps(t).encode()
        try:
            tickets_config.from_dict(tomllib.loads(data.decode()))
        except tickets_config.ConfigError as e:
            raise ModelError(f"tickets: {e}") from None
        files["tickets.toml"] = data
    _deploy(doc)
    return files


def _deploy(doc: dict) -> dict:
    d = doc.get("deploy", {})
    if not isinstance(d, dict) or set(d) - DEPLOY_KEYS:
        raise ModelError(f"deploy: only {sorted(DEPLOY_KEYS)}")
    cur = d.get("current")
    if cur is not None and (not isinstance(cur, str) or not cur.startswith("/")):
        raise ModelError("deploy.current: the absolute path where generations/current is reachable")
    rl = d.get("reload", {})
    if not isinstance(rl, dict) or set(rl) - RELOAD_KEYS:
        raise ModelError(f"deploy.reload: only {sorted(RELOAD_KEYS)}")
    for k, v in rl.items():
        if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
            raise ModelError(f"deploy.reload.{k}: an argv list (no shell); {{seat}} is replaced by the seat name")
    return d


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def from_pieces(*, policies: dict[str, dict], bench: dict | None = None, gateway: dict | None = None,
                engines: dict[str, dict] | None = None, tickets: dict | None = None, briefs: dict | None = None,
                constitution: dict | None = None, deploy: dict | None = None) -> dict:
    """The inverse of render(): hand-written pieces (parsed) -> an office.toml document. `office-gen import` uses it
    to start an office.toml from an existing deployment; render(from_pieces(x)) gives x back (tested)."""
    doc: dict = {}
    if constitution is not None:
        doc["constitution"] = copy.deepcopy(constitution)
    if bench:
        for k in BENCH_KEYS:
            if k in bench:
                doc[k] = copy.deepcopy(bench[k])
    seats: dict = {}
    t_rows = {r["name"]: r for r in (tickets or {}).get("seats", []) if isinstance(r, dict) and "name" in r}
    for name, pol in policies.items():
        if pol.get("seat", name) != name:
            raise ModelError(f"policy {name}: names seat {pol.get('seat')!r}")
        s: dict = {}
        if briefs and name in briefs:
            s["brief"] = briefs[name]
        if name in t_rows and t_rows[name].get("attrs"):
            s["attrs"] = list(t_rows[name]["attrs"])
        if engines and name in engines:
            s.update(copy.deepcopy(engines[name]))
        s.update({k: copy.deepcopy(pol[k]) for k in POLICY_KEYS if k in pol})
        if name in t_rows:
            s["tickets"] = {k: copy.deepcopy(v) for k, v in t_rows[name].items() if k not in ("name", "attrs")}
        seats[name] = s
    doc["seats"] = seats
    if gateway is not None:
        gw = copy.deepcopy(gateway)
        authz = gw.get("mcp", {}).get("policies", {}).get("mcpAuthorization")
        if isinstance(authz, dict):
            authz.pop("rules", None)
        doc["gateway"] = gw
    if tickets is not None:
        doc["tickets"] = {k: copy.deepcopy(v) for k, v in tickets.items() if k != "seats"}
    if deploy is not None:
        doc["deploy"] = copy.deepcopy(deploy)
    return doc
