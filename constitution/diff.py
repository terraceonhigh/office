"""The semantic diff between two generations, and the classifier that decides ordinary versus entrenched. Stdlib only.

normalize() turns an office.toml into a model keyed by stable names (seats by name, tools by target.tool, identities
by id, courts by name), with defaults filled in so that spelling the same thing differently is not a change. It also
computes `sovereignty`: who actually holds power under the constitution, resolved through the bench:
- the sovereign's members (id, kind, lineage) and quorum;
- every identity holding role:principal or role:sysadmin;
- the resolved membership (id, kind, lineage) of the courts that hear amendments, and their settings;
- the root key and the autonomy settings.

Comparing the resolved sets, not just the [constitution] text, is what stops an "ordinary" amendment from widening
sovereignty indirectly: tagging a new identity role:principal, changing an identity's kind, or adding an identity that
an amendment court's tag selector picks up all change `sovereignty`, which is always entrenched.

A change is entrenched when its dotted path matches a mandatory pattern (constitution, sovereignty,
autonomy_acknowledged, and the amendment courts' own entries, in either generation) or one listed in
[constitution].entrenched of either generation. Patterns are fnmatch globs; a pattern also covers everything below
it (`seats.*.caps` covers `seats.researcher.caps.chat-rate.count_max`).
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field

from gate.bench import Bench, norm_id

from .model import MANDATORY_ENTRENCHED, bench_dict

_MODE_RANK = {"deny": 0, "deny(appealable)": 1, "ask": 2, "allow": 3}
_SET_LISTS = {"attrs", "requires", "tags", "jurisdiction", "bench", "powers", "members", "labels"}


@dataclass
class Change:
    path: tuple
    kind: str            # added | removed | changed
    old: object = None
    new: object = None

    @property
    def dotted(self) -> str:
        return ".".join(str(p) for p in self.path)

    def to_dict(self) -> dict:
        return {"path": self.dotted, "kind": self.kind, "old": self.old, "new": self.new}


@dataclass
class Classification:
    entrenched: bool
    entrenched_changes: list = field(default_factory=list)       # dotted paths
    affected_seats: list = field(default_factory=list)
    widened: dict = field(default_factory=dict)                    # seat -> [reasons]
    lines: list = field(default_factory=list)                      # human-readable summary

    def to_dict(self) -> dict:
        return {"class": "entrenched" if self.entrenched else "ordinary", "entrenched": self.entrenched,
                "entrenched_changes": self.entrenched_changes, "affected_seats": self.affected_seats,
                "widened": self.widened, "summary": self.lines}


def _mode(t: dict) -> str:
    m = {"gate": "ask"}.get(t.get("mode"), t.get("mode"))
    return "deny(appealable)" if m == "deny" and t.get("appealable") else m


def _resolved(bench: Bench, ids) -> list:
    return sorted([[i.id, i.kind, i.lineage] for i in ids], key=lambda r: norm_id(r[0]))


def normalize(doc: dict, briefs: dict | None = None) -> dict:
    """office.toml (parsed) -> the comparable model. briefs: seat -> sha256 of the brief, if any."""
    seats = {}
    for name, s in (doc.get("seats") or {}).items():
        tools = {}
        for t in s.get("tools", []):
            tools[f"{t['target']}.{t['name']}"] = {"mode": _mode(t), "strict_args": bool(t.get("strict_args", False)),
                                                    "args": t.get("args", {})}
        seats[name] = {
            "sponsor": s.get("sponsor"), "approval_ttl_s": float(s.get("approval_ttl_s", 3600)),
            "pending_ttl_s": float(s.get("pending_ttl_s", 86400)), "attrs": sorted(s.get("attrs", [])),
            "requires": sorted(s.get("requires", [])),
            "engines": [f"{e.get('harness')}/{e.get('model')}/{e.get('effort') or '-'}/{e.get('auth')}"
                        f" labels={','.join(sorted(e.get('labels', [])))}"
                        + (f" window={e['context_window']}" if "context_window" in e else "")
                        for e in s.get("engines", [])],
            "brief": (briefs or {}).get(name), "tickets": s.get("tickets"),
            "tools": tools, "caps": {c["name"]: {k: v for k, v in c.items() if k != "name"}
                                     for c in s.get("caps", [])}}
    idents = {i["id"]: {"kind": i.get("kind"), "tags": sorted(i.get("tags", [])), "lineage": i.get("lineage", i["id"]),
                        "tier": i.get("tier")} for i in doc.get("identities", [])}
    model = {
        "constitution": doc.get("constitution"),
        "sovereignty": sovereignty(doc),
        "autonomy_acknowledged": doc.get("autonomy_acknowledged"),
        "seats": seats,
        "identities": idents,
        "courts": {c["name"]: c for c in doc.get("courts", [])},
        "court": doc.get("court", {}),
        "tiers": {t["name"]: t for t in doc.get("tiers", [])},
        "classes": doc.get("classes", []),
        "conflicts": {k: sorted(v) for k, v in (doc.get("conflicts") or {}).items()},
        "gateway": doc.get("gateway"),
        "tickets": doc.get("tickets"),
        "deploy": doc.get("deploy"),
    }
    return model


def sovereignty(doc: dict) -> dict | None:
    bd = bench_dict(doc)
    c = doc.get("constitution")
    if bd is None or not isinstance(c, dict):
        return None
    bench = Bench(bd)
    out = {"principals": _resolved(bench, [i for i in bench.identities.values() if i.principal]),
           "root_key": c.get("root_key"), "agents_may_amend": c.get("agents_may_amend", "none"),
           "autonomy_acknowledged": [c.get("autonomy_acknowledged"), bench.autonomy_ack]}
    sov = c.get("sovereign") or {}
    out["sovereign"] = {"members": _resolved(bench, [bench.get(m) for m in sov.get("members", []) if bench.get(m)]),
                        "quorum": sov.get("quorum")}
    courts = {}
    for role in ("amendment_court", "entrenched_court"):
        name = c.get(role) if role == "amendment_court" else c.get(role, c.get("amendment_court"))
        cfg = bench.courts.get(name) if isinstance(name, str) else None
        if cfg is None:
            courts[role] = None
            continue
        courts[role] = {"court": name, "members": _resolved(bench, bench.members(name, "office")),
                        "binding": cfg["binding"], "quorum": cfg["quorum"], "panel_size": cfg["panel_size"]}
    out["courts"] = courts
    out["quorums"] = {"ordinary": c.get("ordinary_quorum", "majority"),
                      "entrenched": c.get("entrenched_quorum", "2/3")}
    return out


def changes(old, new, path=()) -> list[Change]:
    if isinstance(old, dict) and isinstance(new, dict):
        out = []
        for k in old:
            if k not in new:
                out.append(Change(path + (k,), "removed", old[k], None))
        for k in new:
            if k not in old:
                out.append(Change(path + (k,), "added", None, new[k]))
            else:
                out.extend(changes(old[k], new[k], path + (k,)))
        return out
    if old == new:
        return []
    if old is None:
        return [Change(path, "added", None, new)]
    if new is None:
        return [Change(path, "removed", old, None)]
    return [Change(path, "changed", old, new)]


def _match(dotted: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(dotted, pattern) or dotted.startswith(pattern + ".") or \
        fnmatch.fnmatchcase(dotted, pattern + ".*")


def entrenched_patterns(*docs) -> list[str]:
    pats = list(MANDATORY_ENTRENCHED)
    for doc in docs:
        c = (doc or {}).get("constitution") or {}
        for role in ("amendment_court", "entrenched_court"):
            if isinstance(c.get(role), str):
                pats.append(f"courts.{c[role]}")
        pats.extend(x for x in c.get("entrenched", []) if isinstance(x, str))
    return sorted(set(pats))


def _j(v) -> str:
    s = json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    return s if len(s) <= 120 else s[:117] + "..."


def classify(old_doc: dict, new_doc: dict, old_briefs=None, new_briefs=None) -> tuple[list[Change], Classification]:
    old, new = normalize(old_doc, old_briefs), normalize(new_doc, new_briefs)
    ch = changes(old, new)
    pats = entrenched_patterns(old_doc, new_doc)
    ent = [c.dotted for c in ch if any(_match(c.dotted, p) for p in pats)]
    affected, widened, lines = set(), {}, []
    for c in ch:
        p = c.path
        if p[0] == "seats":
            seat = p[1]
            affected.add(seat)
            if len(p) == 2:
                lines.append(f"seat {seat} {c.kind}")
                if c.kind == "added":
                    widened.setdefault(seat, []).append("new seat")
                continue
            if p[2] == "tools" and len(p) >= 4:
                tool = p[3]
                if len(p) == 4 and c.kind == "added":
                    m = c.new["mode"]
                    lines.append(f"seat {seat}: {tool} added as {m}")
                    if m != "deny":
                        widened.setdefault(seat, []).append(f"{tool} added as {m}")
                elif len(p) == 4 and c.kind == "removed":
                    lines.append(f"seat {seat}: {tool} removed (was {c.old['mode']})")
                elif len(p) == 5 and p[4] == "mode":
                    up = _MODE_RANK.get(c.new, 0) > _MODE_RANK.get(c.old, 0)
                    lines.append(f"seat {seat}: {tool} {c.old} -> {c.new}" + (" (widens)" if up else " (narrows)"))
                    if up:
                        widened.setdefault(seat, []).append(f"{tool} {c.old} -> {c.new}")
                else:
                    lines.append(f"seat {seat}: {tool} {'.'.join(map(str, p[4:]))} {c.kind}: "
                                 f"{_j(c.old)} -> {_j(c.new)}")
                    if not (p[4:] == ("strict_args",) and c.new is True):
                        widened.setdefault(seat, []).append(f"{tool} {'.'.join(map(str, p[4:]))} changed")
                continue
            if p[2] == "caps":
                lines.append(f"seat {seat}: cap {'.'.join(map(str, p[3:]))} {c.kind}: {_j(c.old)} -> {_j(c.new)}")
                if c.kind != "added" or len(p) > 4:
                    widened.setdefault(seat, []).append(f"cap {'.'.join(map(str, p[3:]))} {c.kind}")
                continue
            lines.append(f"seat {seat}: {'.'.join(map(str, p[2:]))}: {_j(c.old)} -> {_j(c.new)}")
            continue
        if p[0] == "identities" and len(p) == 2:
            lines.append(f"identity {p[1]} {c.kind}" + (f" ({_j(c.new)})" if c.kind == "added" else ""))
            continue
        if p[0] == "courts" and len(p) == 2:
            lines.append(f"court {p[1]} {c.kind}")
            continue
        lines.append(f"{c.dotted}: {_j(c.old)} -> {_j(c.new)}")
    if len(lines) != len(ch):                                      # one summary line per change, in order
        raise RuntimeError("diff: summary out of step with the changes")
    ent_set = set(ent)
    summary = [("[entrenched] " if c.dotted in ent_set else "") + line for c, line in zip(ch, lines)]
    return ch, Classification(bool(ent), ent, sorted(affected), {k: v for k, v in sorted(widened.items())}, summary)
