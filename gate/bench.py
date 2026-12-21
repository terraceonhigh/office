"""The bench: who the gate knows (principals, justices), court settings, and the gate-held signing key. Stdlib only.

One TOML file on the gate host (OFFICE_BENCH_FILE), never mounted in a seat, read and validated on every use like
the policy directory (no cache, so no missed edits). Anything invalid raises BenchError, and the gate then treats
courts and warrants as unavailable: no warrant matches, no case is opened, gated calls stay with plain approvals.

    [court]
    trial_ttl_s = 86400               # a trial judge has this long to rule (also bounded by the approval's expiry)
    appeal_ttl_s = 259200             # an appellate panel has this long
    panel_size = 0                    # 0: no appellate court (default); else odd
    panel_require_human = true        # at least one human on every appellate panel
    overturn_deny_human_only = true   # a panel that could overturn a deny is humans only
    petition_judge_human = true       # the trial judge on a petition against a deny is a human
    agent_precedent = false           # may an agent judge's ruling set a shape precedent?
    petition_min_reason = 40          # characters; a petition needs a reason
    text_max = 4000
    clerks = 0                        # advisory agent clerks drawn per case (default none)
    principal_fallback = true         # no eligible justice: a principal judges alone (the default court)
    reports = false                   # office-gate courts stats / precedent export
    max_open_per_seat = 20            # open cases per seat; past it, new asks and petitions are refused

    [[identities]]
    id = "principal"                  # free-form; for an agent, the seat id (jwt.sub)
    kind = "human"                    # human | agent
    tags = ["role:principal", "justice:*"]
    lineage = "principal"             # optional, default = id; a claim by the operator, not verified [A]

    [[courts]]                        # optional: the court graph (SPEC 3.7); without it, the core court above
    name = "supreme"
    jurisdiction = ["*"]              # target.tool globs and/or class:<name>; the most specific first instance wins
    bench = ["principal", "cfo"]      # identity ids and/or tags
    panel_size = "all"                # 1 | odd N | "all"
    quorum = "majority"               # or an integer
    powers = ["deny", "leave", "precedent", "overturn_deny", "lift_absolute"]
    binding = "human"                 # human | any ("any" with lift_absolute needs autonomy_acknowledged)
    appeals_to = "..."                # absent = final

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
_TOP = {"court", "identities", "tiers", "classes", "conflicts", "courts", "autonomy_acknowledged"}
# The court graph (SPEC 3.7): any number of courts, each with a jurisdiction, a bench, powers and an optional court it
# appeals to. Without [[courts]] the bench synthesises the core court (one "trial" court, plus "appellate" when
# court.panel_size > 0), which is exactly the behaviour before the graph existed.
_COURT = {"name", "jurisdiction", "bench", "panel_size", "quorum", "powers", "binding", "appeals_to", "first_instance",
          "cooling_off_s", "allow_cap_override", "absolute_precedent", "ttl_s", "on_timeout", "clerks"}
POWERS = ("deny", "leave", "precedent", "overturn_deny", "lift_absolute")
BINDING = ("human", "any")
AUTONOMY_ACK = "no human review; I accept the consequences"
AMENDMENT = "amendment"         # reserved class: constitutional amendment cases (constitution/amend.py)
SELECTOR_RE = re.compile(r"(role:(principal|sysadmin))|(justice:[A-Za-z0-9*?._-]{1,64})|"
                         r"([A-Za-z0-9][A-Za-z0-9._@+-]{0,127})")
_IDENT = {"id", "kind", "tags", "lineage", "tier"}
_TIER = {"name", "sla_s", "on_timeout"}
_CLASS = {"name", "tools", "arg", "min", "max", "values", "trial_tier", "appeal_tier", "agents_bind"}
ON_TIMEOUT = ("pending", "escalate", "deny")
# The default is the core court: one judge (a justice for the domain, else a principal acting alone), the three
# verbs, petitions against appealable denies. Org-scale features are off until configured: appellate panels
# (panel_size > 0), advisory agent clerks (clerks > 0), reports (stats, export), tiers/classes/SLAs ([[tiers]]).
COURT_DEFAULTS = {"trial_ttl_s": 86400.0, "appeal_ttl_s": 259200.0, "panel_size": 0, "panel_require_human": True,
                  "overturn_deny_human_only": True, "petition_judge_human": True, "agent_precedent": False,
                  "petition_min_reason": 40, "text_max": 4000, "clerks": 0, "max_open_per_seat": 20,
                  "principal_fallback": True, "reports": False}
KEY_MIN_BYTES = 32
_LIFT_OFF = {"cooling_off_s": 0.0, "allow_cap_override": False, "absolute_precedent": False}


def t_fi(raw, name):
    return next((t.get("first_instance") for t in raw if isinstance(t, dict) and t.get("name") == name), None)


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
    tier: str | None = None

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
        if c["panel_size"] != 0 and c["panel_size"] % 2 == 0:
            raise BenchError("bench.court.panel_size: 0 (no appeals) or odd")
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
            tier = e.get("tier")
            if tier is not None and not isinstance(tier, str):
                raise BenchError(f"{where}.tier: must be a tier name")
            key = norm_id(iid)
            if key in self.identities:
                raise BenchError(f"{where}.id: duplicate identity {iid!r}")
            self.identities[key] = Identity(iid, kind, frozenset(tags), norm_id(lineage), tier)
        # delegation of authority: tiers (lowest first), request classes, conflicts (segregation of duties)
        tiers = d.get("tiers", [])
        if not isinstance(tiers, list):
            raise BenchError("bench.tiers: must be a list of tables")
        self.tiers: list[dict] = []
        for i, t in enumerate(tiers):
            where = f"tiers[{i}]"
            if not isinstance(t, dict) or set(t) - _TIER or not isinstance(t.get("name"), str) \
                    or not ID_RE.fullmatch(t["name"]):
                raise BenchError(f"{where}: needs a name; keys {sorted(_TIER)}")
            sla = t.get("sla_s")
            if sla is not None and (not isinstance(sla, (int, float)) or isinstance(sla, bool) or not 0 < sla < 1e9):
                raise BenchError(f"{where}.sla_s: must be a positive number")
            ot = t.get("on_timeout", "pending")
            if ot not in ON_TIMEOUT:
                raise BenchError(f"{where}.on_timeout: one of {ON_TIMEOUT} (never allow)")
            if t["name"] in self.tier_names():
                raise BenchError(f"{where}.name: duplicate tier")
            self.tiers.append({"name": t["name"], "sla_s": None if sla is None else float(sla), "on_timeout": ot})
        for i in self.identities.values():
            if i.tier is not None and i.tier not in self.tier_names():
                raise BenchError(f"identity {i.id}: unknown tier {i.tier!r}")
        classes = d.get("classes", [])
        if not isinstance(classes, list):
            raise BenchError("bench.classes: must be a list of tables")
        self.classes: list[dict] = []
        for i, c in enumerate(classes):
            self.classes.append(self._class(c, f"classes[{i}]"))
        conflicts = d.get("conflicts", {})
        if not isinstance(conflicts, dict) or not all(
                isinstance(k, str) and isinstance(v, list) and all(isinstance(x, str) for x in v)
                for k, v in conflicts.items()):
            raise BenchError("bench.conflicts: a table of seat = [identity ids]")
        self.conflicts = {norm_id(k): {norm_id(x) for x in v} for k, v in conflicts.items()}
        self.autonomy_ack = d.get("autonomy_acknowledged")
        if self.autonomy_ack is not None and self.autonomy_ack != AUTONOMY_ACK:
            raise BenchError(f"bench.autonomy_acknowledged: must be exactly {AUTONOMY_ACK!r}")
        self.courts = self._courts(d.get("courts"))

    # -- the court graph ---------------------------------------------------------------------------------------- #
    def _courts(self, raw) -> dict:
        c = self.court
        if raw is None:
            out = {"trial": {"name": "trial", "legacy": True, "jurisdiction": ["*"], "panel_size": 1,
                             "powers": {"deny", "leave", "precedent"}, "binding": "human",
                             "appeals_to": "appellate" if c["panel_size"] else None, "first_instance": True,
                             "tally": "single", "quorum": 1, **_LIFT_OFF}}
            if c["panel_size"]:
                out["appellate"] = {"name": "appellate", "legacy": True, "jurisdiction": ["*"],
                                    "panel_size": c["panel_size"], "powers": set(POWERS) - {"lift_absolute"},
                                    "binding": "human", "appeals_to": None, "first_instance": False,
                                    "tally": "full", "quorum": c["panel_size"] // 2 + 1, **_LIFT_OFF}
            return out
        if c["panel_size"]:
            raise BenchError("bench: court.panel_size and [[courts]] don't mix; give the appellate court its own "
                             "[[courts]] entry")
        if not isinstance(raw, list) or not raw:
            raise BenchError("bench.courts: a non-empty list of tables")
        out: dict = {}
        for i, t in enumerate(raw):
            where = f"courts[{i}]"
            if not isinstance(t, dict) or set(t) - _COURT:
                raise BenchError(f"{where}: unknown keys {sorted(set(t) - _COURT) if isinstance(t, dict) else t!r}")
            name = t.get("name")
            if not isinstance(name, str) or not ID_RE.fullmatch(name):
                raise BenchError(f"{where}.name: must match {ID_RE.pattern}")
            if name in out:
                raise BenchError(f"{where}.name: duplicate court {name!r}")
            jur = t.get("jurisdiction")
            if not isinstance(jur, list) or not jur or not all(
                    isinstance(j, str) and (re.fullmatch(r"class:[A-Za-z0-9._-]+", j) or
                                            re.fullmatch(r"[^\s]+", j)) for j in jur):
                raise BenchError(f"{where}.jurisdiction: a non-empty list of 'target.tool' globs or class:<name>")
            for j in jur:
                # class:amendment is reserved: the constitution's amendment cases (constitution/amend.py). No call
                # is ever classified as it, so a court listing it hears no seat's calls through that entry.
                if j.startswith("class:") and j[6:] not in {k["name"] for k in self.classes} | {"default", AMENDMENT}:
                    raise BenchError(f"{where}.jurisdiction: unknown class {j[6:]!r}")
            sel = t.get("bench")
            if not isinstance(sel, list) or not sel or not all(isinstance(s, str) and SELECTOR_RE.fullmatch(s)
                                                              for s in sel):
                raise BenchError(f"{where}.bench: a non-empty list of identity ids or tags")
            members = self._select(sel)
            if not members:
                raise BenchError(f"{where}.bench: selects no identity")
            binding = t.get("binding", "human")
            if binding not in BINDING:
                raise BenchError(f"{where}.binding: one of {BINDING}")
            if binding == "human" and not any(m.human for m in members):
                raise BenchError(f"{where}: binding = \"human\" but its bench selects no human")
            ps = t.get("panel_size", 1)
            if ps != "all" and (not isinstance(ps, int) or isinstance(ps, bool) or ps < 1 or ps % 2 == 0):
                raise BenchError(f"{where}.panel_size: 1, an odd number, or \"all\"")
            # a whole-body court counts the members whose votes can bind (agents on a human court only advise)
            size = len([m for m in members if m.human or binding == "any"]) if ps == "all" else ps
            q = t.get("quorum", "majority")
            if q == "majority":
                q = size // 2 + 1
            if not isinstance(q, int) or isinstance(q, bool) or not 1 <= q <= size:
                raise BenchError(f"{where}.quorum: \"majority\" or an integer from 1 to {size}")
            powers = t.get("powers", ["deny", "leave", "precedent"])
            if not isinstance(powers, list) or not set(powers) <= set(POWERS):
                raise BenchError(f"{where}.powers: a list of {POWERS}")
            if "lift_absolute" in powers and binding == "any" and self.autonomy_ack != AUTONOMY_ACK:
                raise BenchError(f"{where}: agent votes that lift absolute denies need autonomy_acknowledged = "
                                 f"{AUTONOMY_ACK!r} at the top of the bench file (fully autonomous mode)")
            app = t.get("appeals_to")
            if app is not None and (not isinstance(app, str) or app == name):
                raise BenchError(f"{where}.appeals_to: another court's name")
            fi = t.get("first_instance")
            if fi is not None and not isinstance(fi, bool):
                raise BenchError(f"{where}.first_instance: a boolean")
            cfg = {"name": name, "legacy": False, "jurisdiction": list(jur), "selectors": list(sel),
                   "panel_size": ps, "quorum": q, "powers": set(powers), "binding": binding, "appeals_to": app,
                   "first_instance": fi, "members_n": len(members),
                   # a whole body of one binding member is a single judge (it may refer, and approve/reject)
                   "tally": "single" if ps == 1 or (ps == "all" and size == 1) else "quorum"}
            for k, dflt in _LIFT_OFF.items():
                v = t.get(k, dflt)
                if k == "cooling_off_s":
                    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v < 1e9:
                        raise BenchError(f"{where}.cooling_off_s: seconds >= 0")
                    v = float(v)
                elif not isinstance(v, bool):
                    raise BenchError(f"{where}.{k}: a boolean")
                cfg[k] = v
            ttl = t.get("ttl_s")
            if ttl is not None and (not isinstance(ttl, (int, float)) or isinstance(ttl, bool) or not 0 < ttl < 1e9):
                raise BenchError(f"{where}.ttl_s: a positive number")
            cfg["ttl_s"] = None if ttl is None else float(ttl)
            ot = t.get("on_timeout", "pending")
            if ot not in ON_TIMEOUT or (ot == "escalate" and app is None):
                raise BenchError(f"{where}.on_timeout: one of {ON_TIMEOUT} (escalate needs appeals_to; never allow)")
            cfg["on_timeout"] = ot
            cl = t.get("clerks", c["clerks"])
            if not isinstance(cl, int) or isinstance(cl, bool) or cl < 0:
                raise BenchError(f"{where}.clerks: an integer >= 0")
            cfg["clerks"] = cl
            out[name] = cfg
        targets = {cfg["appeals_to"] for cfg in out.values() if cfg["appeals_to"]}
        for cfg in out.values():
            if cfg["appeals_to"] and cfg["appeals_to"] not in out:
                raise BenchError(f"court {cfg['name']}: appeals_to {cfg['appeals_to']!r} is not a court")
            seen, cur = {cfg["name"]}, cfg["appeals_to"]
            while cur:
                if cur in seen:
                    raise BenchError(f"court {cfg['name']}: the appeals_to chain has a cycle")
                seen.add(cur)
                cur = out[cur]["appeals_to"]
            if cfg["first_instance"] is None:
                cfg["first_instance"] = cfg["name"] not in targets
            if "lift_absolute" in cfg["powers"] and cfg["name"] not in targets and t_fi(raw, cfg["name"]) is not True:
                raise BenchError(f"court {cfg['name']}: lift_absolute on a court no appeal reaches needs "
                                 "first_instance = true (an explicit choice to hear absolute petitions directly)")
        if not any(cfg["first_instance"] for cfg in out.values()):
            raise BenchError("bench.courts: no court of first instance")
        return out

    def _select(self, selectors) -> list[Identity]:
        sel = set(selectors)
        ids = {norm_id(x) for x in selectors}
        return sorted((i for i in self.identities.values() if norm_id(i.id) in ids or sel & i.tags),
                      key=lambda i: norm_id(i.id))

    def members(self, court: str, target: str) -> list[Identity]:
        """The bench a court draws from: its selectors, or (the synthesised core court) the target's justices."""
        cfg = self.courts[court]
        return self.justices(target) if cfg["legacy"] else self._select(cfg["selectors"])

    @property
    def autonomous(self) -> bool:
        """Fully autonomous mode: some court lets agent votes lift absolute deny entries (acknowledged)."""
        return any(c["binding"] == "any" and "lift_absolute" in c["powers"] for c in self.courts.values())

    def route(self, target: str, tool: str, arguments: dict) -> str | None:
        """The court of first instance for a call: the most specific jurisdiction match. A class:<name> entry beats
        any glob; among globs, more literal characters win; ties go to the court listed first."""
        cls = self.classify(target, tool, arguments)["name"]
        best, score = None, -1
        for cfg in self.courts.values():
            if not cfg["first_instance"]:
                continue
            for j in cfg["jurisdiction"]:
                if j.startswith("class:"):
                    s = 100000 if j[6:] == cls else -1
                else:
                    s = len(re.sub(r"[*?\[\]]", "", j)) if fnmatch.fnmatchcase(f"{target}.{tool}", j) else -1
                if s > score:
                    best, score = cfg["name"], s
        return best

    def lift_cfg(self, court) -> dict | None:
        """The settings of a court that may lift absolute deny entries, else None (also for a removed court)."""
        cfg = self.courts.get(court)
        return cfg if cfg and "lift_absolute" in cfg["powers"] else None

    @property
    def lifts_absolute(self) -> bool:
        return any("lift_absolute" in c["powers"] for c in self.courts.values())

    def next_court(self, court, absolute=False) -> str | None:
        """Where an appeal from *court* goes: its appeals_to. For an absolute-deny case, the next court up the chain
        that holds lift_absolute (courts without it are skipped: they could only refuse again)."""
        cfg = self.courts.get(court)
        cur = cfg["appeals_to"] if cfg else None
        while cur:
            if not absolute or self.lift_cfg(cur):
                return cur
            cur = self.courts[cur]["appeals_to"]
        return None

    def can_reach_lift(self, court) -> bool:
        return bool(self.lift_cfg(court) or self.next_court(court, absolute=True))

    def uncovered(self, policies) -> list[str]:
        """Ask-list and appealable deny entries no court of first instance has jurisdiction over. Load-time check for
        deploy.check_config and the gate's start-up: these would otherwise be no_bench (nothing granted) at run
        time. Absolute entries need no court; a petition against one is refused if its court can't reach a lift."""
        out = []
        for seat in sorted(policies):
            for r in policies[seat].tools:
                if r.mode == "gate" or (r.mode == "deny" and r.appealable):
                    if self.route(r.target, r.name, {}) is None:
                        out.append(f"{seat}: {r.target}.{r.name} has no court with jurisdiction")
        return out

    def tier_names(self) -> list[str]:
        return [t["name"] for t in getattr(self, "tiers", [])]

    def rank(self, tier) -> int:
        names = self.tier_names()
        return names.index(tier) if tier in names else -1

    def tier(self, name) -> dict | None:
        return next((t for t in self.tiers if t["name"] == name), None)

    def _class(self, c, where) -> dict:
        if not isinstance(c, dict) or set(c) - _CLASS or not isinstance(c.get("name"), str) \
                or not ID_RE.fullmatch(c["name"]):
            raise BenchError(f"{where}: needs a name; keys {sorted(_CLASS)}")
        if c["name"] == AMENDMENT:
            raise BenchError(f"{where}.name: {c['name']!r} is reserved")
        tools = c.get("tools")
        if not isinstance(tools, list) or not tools or not all(isinstance(t, str) and "." in t for t in tools):
            raise BenchError(f"{where}.tools: a non-empty list of 'target.tool' globs")
        arg = c.get("arg")
        if arg is not None and not isinstance(arg, str):
            raise BenchError(f"{where}.arg: an argument name")
        for k in ("min", "max"):
            if k in c and (arg is None or not isinstance(c[k], (int, float)) or isinstance(c[k], bool)):
                raise BenchError(f"{where}.{k}: a number, with arg")
        if "values" in c and (arg is None or not isinstance(c["values"], list) or not c["values"]):
            raise BenchError(f"{where}.values: a non-empty list, with arg")
        for k in ("trial_tier", "appeal_tier"):
            if k in c and c[k] not in self.tier_names():
                raise BenchError(f"{where}.{k}: unknown tier")
        if not isinstance(c.get("agents_bind", False), bool):
            raise BenchError(f"{where}.agents_bind: a boolean")
        return dict(c)

    def classify(self, target: str, tool: str, arguments: dict) -> dict:
        """The first class whose tools glob and magnitude match; else 'default'. Tiers default to the lowest
        (trial) and the next one up (appeal). A class with a magnitude needs the argument to be present."""
        names = self.tier_names()
        dflt = {"name": "default", "trial_tier": names[0] if names else None,
                "appeal_tier": names[min(1, len(names) - 1)] if names else None, "agents_bind": False}
        def out(c):
            return {**dflt, **{k: c[k] for k in ("name", "trial_tier", "appeal_tier", "agents_bind") if k in c}}
        unclear = []
        for c in self.classes:
            if not any(fnmatch.fnmatchcase(f"{target}.{tool}", g) for g in c["tools"]):
                continue
            if c.get("arg") is not None:
                v = arguments.get(c["arg"]) if isinstance(arguments, dict) else None
                if "values" in c:
                    if not isinstance(v, (str, int, float, bool)):
                        unclear.append(c)
                        continue
                    if not any(type(v) is type(x) and v == x for x in c["values"]):
                        continue
                if "min" in c or "max" in c:
                    if not isinstance(v, (int, float)) or isinstance(v, bool) or v != v:
                        unclear.append(c)
                        continue
                    if ("min" in c and v < c["min"]) or ("max" in c and v > c["max"]):
                        continue
            return out(c)
        if unclear:     # the magnitude can't be read: the most senior of the classes it might be, never a lower one
            r = lambda c: (self.rank(out(c)["appeal_tier"]), self.rank(out(c)["trial_tier"]))  # noqa: E731
            return {**out(max(unclear, key=r)), "agents_bind": False}
        return dflt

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
