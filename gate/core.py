"""The decision core (SPEC 3.1, 3.2). Stdlib only.

Gate.decide() is the whole policy: actor -> policy -> subject -> tool rule -> argument checks ->
(one transaction) caps, allow or approval lookup/consume, audit -> notify. Every exception means
deny ("fail-closed: <ExcClass>").
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import sys
import time
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Callable

from . import court
from .policy import is_number, is_scalar

log = logging.getLogger("gate")


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def request_hash(actor, subject, target, tool, arguments) -> str:
    return hashlib.sha256(canonical_json({"actor": actor, "subject": subject, "target": target,
                                          "tool": tool, "arguments": arguments})).hexdigest()


@dataclass(frozen=True)
class CallRequest:
    actor: str | None
    subject: str | None
    target: str
    tool: str
    arguments: dict
    session_id: str | None = None
    exposed_name: str | None = None


@dataclass(frozen=True)
class Decision:
    verdict: str                 # "allow" | "deny" | "pending"
    reason: str
    request_hash: str | None
    policy_version: str | None
    approval_id: str | None = None
    audit_id: int | None = None
    case_id: str | None = None
    lift_id: str | None = None   # a lifted absolute deny (invariant 20): the adapter marks the Pass for the gateway

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"


class _Deny(Exception):
    """A deny verdict from the pre-transaction steps (1-5)."""


# ---- tools/call params (shared by the ExtMcp adapter and any fallback proxy) ------------------------------------ #
PARAMS_KEYS = frozenset({"name", "arguments", "_meta"})
META_KEYS = frozenset({"progressToken"})      # protocol metadata known not to change what the tool does [A]


def _no_dup_keys(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate JSON key {k!r}")
        d[k] = v
    return d


def _no_constant(c):
    raise ValueError(f"non-finite JSON constant {c}")


def parse_call_params(raw: bytes) -> tuple[str, dict]:
    """Parse raw tools/call params bytes (exactly what goes upstream) into (tool name, arguments).

    Raises ValueError on anything the gate can't vouch for, because the upstream server reads the same bytes
    with its own parser: duplicate keys at any depth (parsers disagree on which one wins), NaN/Infinity,
    top-level keys other than name/arguments/_meta (they would be forwarded unhashed and unchecked), and
    _meta keys other than progressToken.
    """
    params = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys, parse_constant=_no_constant)
    if not isinstance(params, dict):
        raise ValueError("params must be a JSON object")
    extra = set(params) - PARAMS_KEYS
    if extra:
        raise ValueError(f"unexpected params keys {sorted(extra)}")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("params.name must be a non-empty string")
    meta = params.get("_meta", {})
    if meta is not None and (not isinstance(meta, dict) or set(meta) - META_KEYS):
        raise ValueError("params._meta may only carry progressToken")
    arguments = params.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("params.arguments must be a JSON object")
    return name, arguments


# ---- argument checks (SPEC 3.3) ------------------------------------------------------------------------------------ #
def _same_scalar(a, b) -> bool:
    """Exact scalar equality: bool only equals bool, str only str, numbers compare by value."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if is_number(a) and is_number(b):
        return a == b
    return type(a) is type(b) and a == b


def _type_ok(v, t: str) -> bool:
    if t == "string":
        return isinstance(v, str)
    if t == "number":
        return is_number(v)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    return False


def check_arguments(rule, arguments: dict) -> str | None:
    """Return None if the arguments pass, else the deny reason ('argument <name>: <why>')."""
    if rule.strict_args:
        extra = sorted(k for k in arguments if k not in rule.args)
        if extra:
            return f"argument {extra[0]}: not allowed (strict_args)"
    for name, c in rule.args.items():
        if name not in arguments:
            if c.required:
                return f"argument {name}: missing"
            continue
        v = arguments[name]
        if c.type is not None and not _type_ok(v, c.type):
            return f"argument {name}: not of type {c.type}"
        if c.allow is not None:
            if not is_scalar(v) or not any(_same_scalar(v, a) for a in c.allow):
                return f"argument {name}: not in allow-list"
        if c.max_len is not None:
            if not isinstance(v, str):
                return f"argument {name}: not a string"
            if len(v) > c.max_len:
                return f"argument {name}: longer than {c.max_len}"
        if c.allow_pattern is not None:
            if isinstance(v, str):
                ok = c.allow_pattern.fullmatch(v) is not None
            elif isinstance(v, list):
                ok = bool(v) and all(isinstance(x, str) and c.allow_pattern.fullmatch(x) for x in v)
            else:
                ok = False
            if not ok:
                return f"argument {name}: does not match pattern"
        if c.min is not None or c.max is not None:
            if not is_number(v):
                return f"argument {name}: not a number"
            if c.min is not None and v < c.min:
                return f"argument {name}: below min {c.min}"
            if c.max is not None and v > c.max:
                return f"argument {name}: above max {c.max}"
    return None


# ---- the gate ------------------------------------------------------------------------------------------------------ #
class Gate:
    def __init__(self, policies, store, *, clock: Callable[[], float] = time.time,
                 notify: Callable[[dict], None] | None = None, bench=None, constitution=None):
        self.policies = policies
        self.store = store
        self.clock = clock
        self.notify = notify
        self.bench = bench          # gate.bench.FileBench / StaticBench, or None: no warrants, no courts
        # constitution.amend.Constitution over the gate's read-only view of the generations (no constitution key),
        # or None: then the office channel's amendment tools are refused. Agents vote on amendments only this way.
        self.constitution = constitution

    # -- decide ------------------------------------------------------------------------------------------------- #
    def decide(self, req: CallRequest) -> Decision:
        ctx: dict = {"actor": None, "subject": None, "request_hash": None, "policy_version": None}
        try:
            return self._decide(req, ctx)
        except _Deny as d:
            return self._deny_audited(req, ctx, str(d))
        except Exception as e:  # noqa: BLE001 - fail closed on anything
            log.warning("gate fail-closed: %r", e)
            return self._deny_audited(req, ctx, f"fail-closed: {type(e).__name__}")

    def _decide(self, req: CallRequest, ctx: dict) -> Decision:
        now = float(self.clock())
        if not math.isfinite(now):
            raise ValueError("clock is not finite")
        # 1. actor
        actor = req.actor
        if not isinstance(actor, str) or not actor:
            raise _Deny("no actor")
        ctx["actor"] = actor
        # 2. policy
        policy = self.policies.get(actor)
        if policy is None or policy.seat != actor:
            raise _Deny("no policy")
        ctx["policy_version"] = policy.version
        # 3. subject: from the request (gateway metadata) or the sponsor; never from arguments
        subject = req.subject or policy.sponsor
        ctx["subject"] = subject
        # 4. tool rule
        if not isinstance(req.target, str) or not isinstance(req.tool, str):
            raise _Deny("bad target or tool")
        rule = policy.tool(req.target, req.tool)
        absolute = rule is not None and rule.mode == "deny" and not rule.appealable
        if rule is None or (absolute and not self._lifts_configured()):
            raise _Deny("tool not allowed")
        bench = key = None
        if self.bench is not None and rule.mode in ("gate", "deny"):
            bench, key = self.bench.bench(), self.bench.key()   # unreadable: raises, so fail closed (deny)
        args = req.arguments
        if not isinstance(args, dict):
            raise _Deny("bad arguments")
        # 6 (early, for the audit of argument denials). canonical_json raises on NaN etc. -> fail-closed.
        h = request_hash(actor, subject, req.target, req.tool, args)
        ctx["request_hash"] = h
        # 5. argument checks, plus sum caps need a numeric argument
        why = check_arguments(rule, args)
        if why:
            raise _Deny(why)
        caps = [c for c in policy.caps if c.covers(req.target, req.tool)]
        cap_amount = None
        for c in caps:
            if c.sum_arg is not None:
                v = args.get(c.sum_arg)
                if not is_number(v):
                    raise _Deny(f"argument {c.sum_arg}: must be a number (cap {c.name})")
                if v < 0:      # a negative contribution would lower the window total and open the cap
                    raise _Deny(f"argument {c.sum_arg}: must not be negative (cap {c.name})")
                if cap_amount is None:
                    cap_amount = float(v)
        v_ = policy.version
        args_json = canonical_json(args).decode()

        new_pending = None
        new_case = None
        with self.store.transaction() as conn:
            verdict, reason, approval_id, approver = None, None, None, None
            auth = {"warrant_id": None, "warrant_hash": None, "case_id": None, "precedent_id": None,
                    "autonomous": None}
            # invariant 5: any policy change voids this seat's open approvals, whatever the tool's mode
            conn.execute(
                "UPDATE approvals SET status = 'void', reason = 'policy changed' WHERE actor = ? "
                "AND status IN ('pending','approved') AND policy_version != ?", (actor, v_))
            # 7.1 caps: allowed audit rows for this actor, any session, inside the window, plus this call
            # an absolute entry: caps matter only once a usable lift exists (without one the call is refused anyway,
            # and the refusal must say so, so that it can be petitioned); a lift naming a cap override skips them
            skip_caps = False
            if absolute and caps:
                lf, st = court.find_lift(conn, now, key, bench, actor, h, v_)
                if st == "ok":
                    skip_caps = bool(lf["cap_override"])
                elif st == "none":         # no lift: caps matter only if an allow precedent would let it run
                    pa = court.find_precedent(conn, key, actor, subject, req.target, req.tool, v_, args, {},
                                              outcome="allow")
                    pd = court.find_precedent(conn, key, actor, subject, req.target, req.tool, v_, args, {},
                                              outcome="deny")
                    skip_caps = pd is not None or pa is None or not court.absolute_precedent_ok(conn, now, bench, pa)
                else:                      # cooling off: the call waits, nothing runs
                    skip_caps = True
            for c in caps:
                if skip_caps:
                    break
                rows = conn.execute(
                    "SELECT target, tool, arguments_json FROM audit "
                    "WHERE actor = ? AND verdict = 'allow' AND ts > ?",
                    (actor, now - c.window_s)).fetchall()
                rows = [r for r in rows if c.covers(r["target"], r["tool"])]
                if c.count_max is not None:
                    over = len(rows) + 1 > c.count_max
                else:
                    total = float(args[c.sum_arg])
                    for r in rows:
                        prev = json.loads(r["arguments_json"]).get(c.sum_arg)
                        if not is_number(prev):
                            raise ValueError(f"cap {c.name}: non-numeric {c.sum_arg} in audit history")
                        total += max(prev, 0)
                    over = total > c.max
                if over:
                    verdict, reason = "deny", f"cap {c.name} exceeded"
                    break
            if verdict is None and rule.mode == "allow":
                verdict, reason = "allow", "allowed by policy"
            elif verdict is None and bench is not None:
                verdict, reason, approval_id, approver, new_pending, new_case = self._court_path(
                    conn, now, bench, key, policy, rule, req, actor, subject, h, v_, args, args_json, auth)
            elif verdict is None and rule.mode == "deny":     # appealable, but no bench: no court to petition
                verdict, reason = "deny", "tool not allowed"
            elif verdict is None:  # gate mode
                row = conn.execute(
                    "SELECT * FROM approvals WHERE request_hash = ? AND policy_version = ? "
                    "AND status IN ('pending','approved')", (h, v_)).fetchone()
                if row is not None and row["status"] == "approved":
                    approval_id = row["approval_id"]
                    if row["expires_at"] <= now:
                        conn.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = ? "
                                     "AND status = 'approved'", (approval_id,))
                        verdict, reason = "deny", "approval expired"
                    else:
                        cur = conn.execute(
                            "UPDATE approvals SET status = 'consumed', consumed_at = ? "
                            "WHERE approval_id = ? AND status = 'approved'", (now, approval_id))
                        if cur.rowcount != 1:
                            verdict, reason = "deny", "approval already used"
                        else:
                            verdict, reason, approver = "allow", "approved", row["approver"]
                elif row is not None and row["expires_at"] > now:     # pending, still open
                    verdict, reason, approval_id = "pending", "approval pending", row["approval_id"]
                else:
                    if row is not None:                                 # pending but expired
                        conn.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = ? "
                                     "AND status = 'pending'", (row["approval_id"],))
                    approval_id = uuid.uuid4().hex
                    conn.execute(
                        "INSERT INTO approvals (approval_id, request_hash, policy_version, actor, subject, "
                        "target, tool, exposed_name, arguments_json, status, created_at, expires_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?, 'pending', ?, ?)",
                        (approval_id, h, v_, actor, subject, req.target, req.tool, req.exposed_name,
                         args_json, now, now + float(policy.pending_ttl_s)))
                    new_pending = approval_id
                    verdict, reason = "pending", "approval pending"
            if verdict != "pending":
                new_pending = None
            if auth["warrant_id"] and verdict == "allow":
                subject = auth.pop("grantor")              # on whose authority: the warrant's grantor
            auth.pop("grantor", None)
            lift = auth.pop("lift", None)
            if bench is not None and verdict in ("allow", "deny") and auth.get("case_id"):
                # decided without any human (fully autonomous mode, or agents_bind): marked on the audit row
                auth["autonomous"] = int(bool(lift["autonomous"]) if lift is not None and verdict == "allow"
                                         else court.case_autonomous(conn, auth["case_id"]))
            if lift is not None and verdict == "allow":    # on whose authority: the court that lifted it
                subject = f"{lift['court']}:{lift['case_id']}"
                approver = ",".join(lift["ayes"])
                reason += f" (ayes {len(lift['ayes'])}/{len(lift['eligible'])}, quorum {lift['quorum']}" + \
                    (", cap override" if lift["cap_override"] else "") + \
                    (", autonomous: no human vote" if lift.get("autonomous") else "") + ")"
            audit_row = self._audit_row(req, now, actor, subject, approver, args_json, h, v_, verdict, reason,
                                        approval_id, cap_amount if verdict == "allow" else None, auth)
            audit_id = self.store.append_audit(audit_row, conn=conn)
            if new_case is not None:
                conn.execute("UPDATE cases SET call_audit_id = ? WHERE case_id = ?", (audit_id, new_case))
            view = self.store.approval(new_pending, conn=conn) if new_pending else None
            case_view = court.case_row(conn, new_case) if new_case else None

        _emit(audit_row, audit_id)
        if view is not None:
            self._notify(view)
        if case_view is not None:
            self._notify(self._case_notice(case_view))
        return Decision(verdict, reason, h, v_, approval_id, audit_id, auth.get("case_id"),
                        lift["lift_id"] if lift is not None and verdict == "allow" else None)

    def _lifts_configured(self) -> bool:
        """Does any court on the bench hold the power to lift an absolute deny? Unreadable bench: no (the call is then
        refused exactly as without a bench)."""
        if self.bench is None:
            return False
        try:
            return self.bench.bench().lifts_absolute
        except Exception:  # noqa: BLE001
            return False

    def _court_path(self, conn, now, bench, key, policy, rule, req, actor, subject, h, v_, args, args_json, auth):
        """Ask-list and appealable deny-list calls when a bench is configured (SPEC 3.7). Returns
        (verdict, reason, approval_id, approver, new_pending_id, new_case_id)."""
        court.sweep(conn, now, bench, self.policies)
        conn.execute("UPDATE approvals SET status = 'void', reason = 'policy changed' WHERE actor = ? "
                     "AND status IN ('pending','approved') AND policy_version != ?", (actor, v_))
        if rule.mode == "deny" and not rule.appealable:
            return self._absolute_path(conn, now, bench, key, req, actor, subject, h, v_, args, auth)
        # 1. one-time leave (a human approval, or a court's leave) for exactly this request: consume it
        row = conn.execute("SELECT * FROM approvals WHERE request_hash = ? AND policy_version = ? "
                           "AND status IN ('pending','approved')", (h, v_)).fetchone()
        if row is not None and row["status"] == "approved":
            if row["expires_at"] <= now:
                conn.execute("UPDATE approvals SET status='expired' WHERE approval_id=? AND status='approved'",
                             (row["approval_id"],))
                row = None
            else:
                cur = conn.execute("UPDATE approvals SET status='consumed', consumed_at=? WHERE approval_id=? "
                                   "AND status='approved'", (now, row["approval_id"]))
                if cur.rowcount != 1:
                    return "deny", "approval already used", row["approval_id"], None, None, None
                c = conn.execute("SELECT case_id FROM cases WHERE request_hash=? AND policy_version=? AND "
                                 "outcome='allow' ORDER BY decided_at DESC LIMIT 1", (h, v_)).fetchone()
                auth["case_id"] = c["case_id"] if c else None
                return "allow", "approved", row["approval_id"], row["approver"], None, None
        ws = court.live_warrants(conn, now, key, actor, v_)
        by_id = {w["warrant_id"]: w for w in ws}
        # 2. a standing refusal (deny-shape precedent) wins over any standing grant: forbid wins
        p = court.find_precedent(conn, key, actor, subject, req.target, req.tool, v_, args, by_id, outcome="deny")
        if p is not None:
            auth.update(precedent_id=p["precedent_id"], case_id=p["case_id"])
            return "deny", f"precedent {p['precedent_id']}: refused", None, None, None, None
        # 3. warrants: ask-list only (subset rule: a warrant never reaches allow or deny entries)
        ambiguous = None
        if rule.mode == "gate":
            for w in ws:
                r = court.scope_eval(w["scope"], req.target, req.tool, args)
                if r == "in" and court.warrant_cap_ok(conn, now, w):
                    auth.update(warrant_id=w["warrant_id"], warrant_hash=w["body_hash"], grantor=w["grantor"])
                    if row is not None:            # an open request this warrant now settles
                        conn.execute("UPDATE approvals SET status='void', reason=? WHERE approval_id=? AND "
                                     "status='pending'", (f"settled by warrant {w['warrant_id']}", row["approval_id"]))
                        conn.execute("UPDATE cases SET status='void', decided_at=? WHERE approval_id=? AND "
                                     "status='open'", (now, row["approval_id"]))
                    return "allow", f"warrant {w['warrant_id']}", None, w["grantor"], None, None
                if r == "ambiguous" and ambiguous is None:
                    ambiguous = w
        # 4. a standing grant (allow-shape precedent)
        p = court.find_precedent(conn, key, actor, subject, req.target, req.tool, v_, args, by_id, outcome="allow")
        if p is not None:
            auth.update(precedent_id=p["precedent_id"], case_id=p["case_id"])
            return "allow", f"precedent {p['precedent_id']}", None, p["created_by"], None, None
        # 5. this exact request is on appeal, or was refused by a court: no second trial, no re-roll of the judge
        c = conn.execute("SELECT case_id FROM cases WHERE request_hash=? AND policy_version=? AND stage='appeal' "
                         "AND status='open' ORDER BY created_at DESC LIMIT 1", (h, v_)).fetchone()
        if c is not None:
            auth["case_id"] = c["case_id"]
            return "pending", f"on appeal (case {c['case_id']})", None, None, None, None
        c = conn.execute("SELECT case_id FROM cases WHERE request_hash=? AND policy_version=? AND status='decided' "
                         "AND outcome='deny' ORDER BY decided_at DESC LIMIT 1", (h, v_)).fetchone()
        if c is not None:
            auth["case_id"] = c["case_id"]
            return "deny", f"refused by court case {c['case_id']} (appeal: office appeal {c['case_id']})", \
                None, None, None, None
        if rule.mode == "deny":
            return "deny", "deny entry (appealable): petition with office petition <call_id> --text REASON", \
                None, None, None, None
        # 6. ask: an open request stays pending; otherwise open one and refer it to the trial court
        if row is not None and row["expires_at"] > now:
            c = conn.execute("SELECT case_id FROM cases WHERE approval_id=? ORDER BY created_at DESC LIMIT 1",
                             (row["approval_id"],)).fetchone()
            auth["case_id"] = c["case_id"] if c else None
            return "pending", "approval pending", row["approval_id"], None, None, None
        if row is not None:
            conn.execute("UPDATE approvals SET status='expired' WHERE approval_id=? AND status='pending'",
                         (row["approval_id"],))
        if court.open_cases(conn, actor) >= bench.court["max_open_per_seat"]:
            return "deny", "docket full: too many open cases for this seat", None, None, None, None
        approval_id = uuid.uuid4().hex
        expires = now + float(policy.pending_ttl_s)
        conn.execute(
            "INSERT INTO approvals (approval_id, request_hash, policy_version, actor, subject, target, tool, "
            "exposed_name, arguments_json, status, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?, 'pending', ?, ?)",
            (approval_id, h, v_, actor, subject, req.target, req.tool, req.exposed_name, args_json, now, expires))
        kind = "warrant" if ambiguous else "ask"
        src = {"actor": actor, "subject": subject, "target": req.target, "tool": req.tool,
               "exposed_name": req.exposed_name, "arguments_json": args_json, "request_hash": h, "policy_version": v_}
        case = court.open_case(conn, now, bench, self.policies, kind=kind, stage="trial", src=src,
                               deadline=expires, approval_id=approval_id,
                               warrant_id=ambiguous["warrant_id"] if ambiguous else None)
        auth["case_id"] = case["case_id"]
        return "pending", "approval pending", approval_id, None, approval_id, case["case_id"]

    def _absolute_path(self, conn, now, bench, key, req, actor, subject, h, v_, args, auth):
        """An absolute deny entry, on a bench where a higher court may lift one (invariant 20). Only a verified,
        in-time lift for exactly this request (or an allow precedent that court may set) lets it run; nothing a
        single identity does can. Ask-list machinery (approvals, warrants, trial referral) never applies here."""
        lift, st = court.find_lift(conn, now, key, bench, actor, h, v_)
        if st == "ok":
            if not court.consume_lift(conn, now, lift["lift_id"]):
                return "deny", "lift already used", None, None, None, None
            auth.update(case_id=lift["case_id"], lift=lift)
            return "allow", f"lifted by the {lift['court']} court", None, None, None, None
        if st == "cooling":
            auth["case_id"] = lift["case_id"]
            return "pending", f"lifted by the {lift['court']} court; cooling off until {lift['not_before']}", \
                None, None, None, None
        p = court.find_precedent(conn, key, actor, subject, req.target, req.tool, v_, args, {}, outcome="deny")
        if p is not None:
            auth.update(precedent_id=p["precedent_id"], case_id=p["case_id"])
            return "deny", f"precedent {p['precedent_id']}: refused", None, None, None, None
        p = court.find_precedent(conn, key, actor, subject, req.target, req.tool, v_, args, {}, outcome="allow")
        if p is not None and court.absolute_precedent_ok(conn, now, bench, p):
            auth.update(precedent_id=p["precedent_id"], case_id=p["case_id"])
            return "allow", f"precedent {p['precedent_id']} (absolute entry)", None, p["created_by"], None, None
        c = conn.execute("SELECT case_id FROM cases WHERE request_hash=? AND policy_version=? AND stage='appeal' "
                         "AND status='open' ORDER BY created_at DESC LIMIT 1", (h, v_)).fetchone()
        if c is not None:
            auth["case_id"] = c["case_id"]
            return "pending", f"before a higher court (case {c['case_id']})", None, None, None, None
        c = conn.execute("SELECT case_id FROM cases WHERE request_hash=? AND policy_version=? AND status='decided' "
                         "AND outcome='deny' ORDER BY decided_at DESC LIMIT 1", (h, v_)).fetchone()
        if c is not None:
            auth["case_id"] = c["case_id"]
            return "deny", f"refused by court case {c['case_id']} (appeal: office appeal {c['case_id']})", \
                None, None, None, None
        return "deny", "deny entry (absolute): only a higher court can lift it; petition with office petition " \
            "<call_id> --text REASON", None, None, None, None

    @staticmethod
    def _audit_row(req, now, actor, subject, approver, args_json, h, version, verdict, reason, approval_id,
                   cap_amount, auth=None) -> dict:
        return {**(auth or {}), "ts": now, "actor": actor, "subject": subject, "approver": approver,
                "session_id": req.session_id if isinstance(req.session_id, str) else None,
                "target": req.target if isinstance(req.target, str) else None,
                "tool": req.tool if isinstance(req.tool, str) else None,
                "exposed_name": req.exposed_name if isinstance(req.exposed_name, str) else None,
                "arguments_json": args_json, "request_hash": h, "policy_version": version,
                "verdict": verdict, "reason": reason, "approval_id": approval_id, "cap_amount": cap_amount}

    def _deny_audited(self, req, ctx, reason: str) -> Decision:
        """Deny, and audit it best effort in its own transaction. Never raises."""
        audit_id = None
        try:
            try:
                args_json = canonical_json(req.arguments).decode()
            except Exception:  # noqa: BLE001
                args_json = None
            now = float(self.clock())
            row = self._audit_row(req, now, ctx["actor"], ctx["subject"], None, args_json, ctx["request_hash"],
                                  ctx["policy_version"], "deny", reason, None, None)
            audit_id = self.store.append_audit(row)
            _emit(row, audit_id)
        except Exception as e:  # noqa: BLE001 - the verdict is deny regardless
            log.warning("could not audit a deny (%s): %r", reason, e)
            audit_id = None
        return Decision("deny", reason, ctx.get("request_hash"), ctx.get("policy_version"), None, audit_id)

    def _notify(self, view: dict) -> None:
        if self.notify is None:
            return
        try:
            self.notify(view)
        except Exception as e:  # noqa: BLE001 - notification never changes a verdict
            log.warning("approval notify failed for %s: %r", view.get("approval_id"), e)

    # -- tools/list --------------------------------------------------------------------------------------------- #
    def filter_tools(self, actor, target, tools) -> list:
        try:
            if not isinstance(actor, str) or not actor:
                return []
            policy = self.policies.get(actor)
            if policy is None or policy.seat != actor:
                return []
            out = []
            for t in tools:
                name = t.get("name") if isinstance(t, dict) else None
                if not isinstance(name, str):
                    continue
                rule = policy.tool(target, name)
                prefix = f"{target}_"
                if rule is None and name.startswith(prefix):      # multiplexed name [A]
                    rule = policy.tool(target, name[len(prefix):])
                if rule is not None and (rule.mode in ("allow", "gate") or (rule.mode == "deny" and rule.appealable)):
                    out.append(t)
            return out
        except Exception as e:  # noqa: BLE001
            log.warning("filter_tools fail-closed: %r", e)
            return []

    # -- approver actions --------------------------------------------------------------------------------------- #
    def approve(self, approval_id, approver, ttl_s=None) -> dict:
        if not isinstance(approver, str) or not approver.strip():
            raise ValueError("approver is required")
        if ttl_s is not None and (not is_number(ttl_s) or ttl_s <= 0):
            raise ValueError("ttl_s must be a positive number")
        now = float(self.clock())
        with self.store.transaction() as conn:
            row = self.store.approval(approval_id, conn=conn)
            if row is None:
                raise ValueError("no such approval")
            if row["status"] != "pending":
                raise ValueError(f"approval is {row['status']}, not pending")
            if row["expires_at"] <= now:
                raise ValueError("approval request has expired")
            if _same_id(approver, row["actor"]):
                raise ValueError("a seat cannot approve its own request")
            policy = self.policies.get(row["actor"])
            if policy is None or policy.seat != row["actor"]:
                raise ValueError("seat has no policy")
            if policy.version != row["policy_version"]:
                raise ValueError("seat policy changed since the request; it will be re-requested")
            ttl = float(ttl_s if ttl_s is not None else policy.approval_ttl_s)
            self._close_case_by_approval(conn, now, row, approver, "leave")
            cur = conn.execute(
                "UPDATE approvals SET status = 'approved', approver = ?, decided_at = ?, expires_at = ? "
                "WHERE approval_id = ? AND status = 'pending'", (approver.strip(), now, now + ttl, approval_id))
            if cur.rowcount != 1:
                raise ValueError("approval changed concurrently")
            return self.store.approval(approval_id, conn=conn)

    def reject(self, approval_id, approver, reason="") -> dict:
        if not isinstance(approver, str) or not approver.strip():
            raise ValueError("approver is required")
        now = float(self.clock())
        with self.store.transaction() as conn:
            row = self.store.approval(approval_id, conn=conn)
            if row is None:
                raise ValueError("no such approval")
            if row["status"] not in ("pending", "approved"):
                raise ValueError(f"approval is {row['status']}, cannot reject")
            if _same_id(approver, row["actor"]):
                raise ValueError("a seat cannot decide its own request")
            self._close_case_by_approval(conn, now, row, approver, "deny")
            cur = conn.execute(
                "UPDATE approvals SET status = 'rejected', approver = ?, decided_at = ?, reason = ? "
                "WHERE approval_id = ? AND status IN ('pending','approved')",
                (approver.strip(), now, str(reason or ""), approval_id))
            if cur.rowcount != 1:
                raise ValueError("approval changed concurrently")
            return self.store.approval(approval_id, conn=conn)


    # -- courts and warrants (SPEC 3.7): every write in one gate transaction ------------------------------------- #
    def _close_case_by_approval(self, conn, now, approval, approver, verb) -> None:
        """office-gate approve/reject on a request the court holds: only its trial judge or the sovereign."""
        case = conn.execute("SELECT * FROM cases WHERE approval_id = ? AND status IN ('open','no_bench','expired') "
                            "ORDER BY created_at DESC LIMIT 1", (approval["approval_id"],)).fetchone()
        if case is None:
            return
        if self.bench is None:
            raise ValueError("the court holds this request: decide it with the bench configured (--bench, --key)")
        bench = self.bench.bench()
        who = bench.get(approver)
        cfg = bench.courts.get(court.court_of(dict(case)))
        single = cfg is not None and cfg["tally"] == "single" and case["stage"] == "trial"
        # only a single judge may decide through approve/reject; a panel decides by its votes (or a principal acts)
        on_bench = single and who is not None and _same_id(who.id, (json.loads(case["bench_json"]) or [""])[0]) \
            and case["status"] == "open"
        if who is None or not (who.principal or on_bench):
            raise ValueError("the court holds this request: only its trial judge or a principal can decide it")
        court.event(conn, now, case["case_id"], "vote" if on_bench and not who.principal else "sovereign", who.id,
                    {"verb": verb, "outcome": None, "vary": [], "reason": "via office-gate approve/reject",
                     "stage": case["stage"]})
        conn.execute("UPDATE cases SET status='decided', outcome=?, decided_at=? WHERE case_id=?",
                     ("allow" if verb == "leave" else "deny", now, case["case_id"]))
        court.event(conn, now, case["case_id"], "decided", who.id, {"verb": verb, "outcome": None,
                                                                     "precedent_id": None, "vary": []})

    def _court(self):
        if self.bench is None:
            raise ValueError("no bench is configured (OFFICE_BENCH_FILE, OFFICE_GATE_KEY_FILE)")
        return self.bench.bench(), self.bench.key(), float(self.clock())

    def issue_warrant(self, grantor, grantee, scope, **kw) -> dict:
        bench, key, now = self._court()
        with self.store.transaction() as conn:
            return court.issue_warrant(conn, now, key, bench, self.policies, grantor=grantor, grantee=grantee,
                                       scope=scope, **kw)

    def revoke_warrant(self, warrant_id, by, reason="") -> dict:
        bench, _, now = self._court()
        with self.store.transaction() as conn:
            return court.revoke_warrant(conn, now, bench, warrant_id, by, reason)

    def warrants(self, grantee=None, live_only=False) -> list[dict]:
        """Rows with their verified bodies; 'verified' is False for a row whose signature fails."""
        bench, key, now = self._court()
        out = []
        for r in self.store.rows("warrants", "grantee = ?" if grantee else "", (grantee,) if grantee else (),
                                 "issued_at"):
            body = json.loads(r["body_json"])
            ok = court.verify(key, r["body_json"], r["sig"])
            pol = self.policies.get(r["grantee"])
            live = ok and r["status"] == "live" and pol is not None and pol.version == body["policy_version"] \
                and (body["expires_at"] is None or now < body["expires_at"])
            if live_only and not live:
                continue
            out.append({**body, "status": r["status"], "verified": ok, "live": live, "body_hash": r["body_hash"],
                        "revoked_at": r["revoked_at"], "revoked_by": r["revoked_by"]})
        return out

    def rule(self, case_id, judge, verb, outcome=None, vary=None, reason="", *, via="cli", request_hash=None,
             cap_override=False) -> dict:
        bench, key, now = self._court()
        with self.store.transaction() as conn:
            out = court.rule(conn, now, key, bench, self.policies, case_id, judge, verb, outcome, vary, reason,
                             via=via, request_hash=request_hash, cap_override=cap_override)
            notices = self._court_notices(conn, now, case_id)
        for n in notices:
            self._notify(n)
        return out

    def withdraw(self, case_id, member, reason="") -> dict:
        bench, key, now = self._court()
        with self.store.transaction() as conn:
            out = court.withdraw(conn, now, key, bench, self.policies, case_id, member, reason)
            notices = self._court_notices(conn, now, case_id)
        for n in notices:
            self._notify(n)
        return out

    def lifts(self, status="live") -> list[dict]:
        """Lifts of absolute deny entries, with their verified bodies ('verified' False on a bad signature)."""
        _, key, _ = self._court()
        return [{**json.loads(r["body_json"]), "status": r["status"], "closed_at": r["closed_at"],
                 "verified": court.verify(key, r["body_json"], r["sig"])}
                for r in self.store.rows("lifts", "status = ?" if status else "", (status,) if status else (),
                                         "created_at")]

    @staticmethod
    def _court_notices(conn, now, case_id) -> list[dict]:
        """Webhook bodies for what a ruling just did: a case referred up (kind case) and a lift granted (kind
        lift). The body says which court and which members sit, so a chat adapter can notify each."""
        out = []
        for r in conn.execute("SELECT * FROM cases WHERE parent_id=? AND created_at=?", (case_id, now)):
            out.append(Gate._case_notice(dict(r)))
        for r in conn.execute("SELECT body_json FROM lifts WHERE case_id=? AND created_at=?", (case_id, now)):
            out.append({"kind": "lift", **json.loads(r[0]), "notice": court.DATA_NOTICE})
        return out

    @staticmethod
    def _case_notice(case: dict) -> dict:
        # "kind" says which body this is (the approval body has none); the case's own kind is "case_kind". (Before
        # this fix the case row's kind, ask|petition|warrant, overwrote "case", contrary to SPEC 3.6.)
        return {**case, "kind": "case", "case_kind": case["kind"], "court": court.court_of(case),
                "members": json.loads(case["bench_json"]), "notice": court.DATA_NOTICE}

    def appeal(self, case_id, party, text="") -> dict:
        bench, _, now = self._court()
        with self.store.transaction() as conn:
            out = court.appeal(conn, now, bench, self.policies, case_id, party=party, text=text)
        self._notify(self._case_notice(out))
        return out

    def petition(self, call_id, actor, text) -> dict:
        bench, _, now = self._court()
        if not isinstance(call_id, int) or isinstance(call_id, bool):
            raise ValueError("call_id must be an integer (the call_id from the refusal)")
        with self.store.transaction() as conn:
            out = court.petition(conn, now, bench, self.policies, call_id, actor, text, None)
        self._notify(self._case_notice(out))
        return out

    def sovereign(self, case_id, by, verb, outcome=None, vary=None, reason="") -> dict:
        bench, key, now = self._court()
        with self.store.transaction() as conn:
            return court.sovereign(conn, now, key, bench, self.policies, case_id, by, verb, outcome, vary, reason)

    def overrule(self, precedent_id, by, reason="") -> dict:
        bench, _, now = self._court()
        with self.store.transaction() as conn:
            return court.overrule_precedent(conn, now, bench, precedent_id, by, reason)

    def _reports(self):
        bench, key, now = self._court()
        if not bench.court["reports"]:
            raise ValueError("reports are off (court.reports = false)")
        return bench

    def stats(self) -> dict:
        bench = self._reports()
        with self.store.transaction() as conn:
            return court.stats(conn, bench)

    def export_precedent(self, min_count=3) -> list[dict]:
        self._reports()
        with self.store.transaction() as conn:
            return court.export(conn, self.policies, min_count)

    def case(self, case_id) -> dict | None:
        self._court()
        with self.store.transaction() as conn:
            c = court.case_row(conn, case_id)
            return court.docket_view(conn, c, self.policies) if c else None

    def docket(self, judge=None, status="open") -> list[dict]:
        bench, _, now = self._court()
        with self.store.transaction() as conn:
            court.sweep(conn, now, bench, self.policies)
            rows = conn.execute("SELECT * FROM cases" + (" WHERE status = ?" if status else "") +
                                " ORDER BY created_at", (status,) if status else ()).fetchall()
            out = []
            for r in rows:
                if judge is not None:
                    seats = json.loads(r["bench_json"]) + json.loads(r["clerks_json"] or "[]")
                    if not any(_same_id(judge, j) for j in seats):
                        continue
                    if any(_same_id(judge, v["who"]) for v in
                           court.votes(conn, r["case_id"]) + court.opinions(conn, r["case_id"])):
                        continue
                out.append(court.docket_view(conn, dict(r), self.policies))
            return out

    # -- the seat's own channel: target "office", answered by the gate itself, never forwarded ------------------- #
    SELF_TOOLS = ("warrants", "cases", "petition", "appeal", "docket", "rule", "amendments", "amend_vote")

    def selfservice(self, actor, tool, arguments) -> dict:
        """{ok: true, result} or {ok: false, error}. The actor is the gateway's jwt.sub, never an argument."""
        try:
            if not isinstance(actor, str) or not actor:
                raise ValueError("no actor")
            pol = self.policies.get(actor)
            if pol is None or pol.seat != actor:
                raise ValueError("no policy")
            if tool not in self.SELF_TOOLS:
                raise ValueError(f"unknown office tool {tool!r}; one of {list(self.SELF_TOOLS)}")
            a = arguments if isinstance(arguments, dict) else {}
            allowed = {"warrants": set(), "cases": set(), "docket": set(), "petition": {"call_id", "text"},
                       "appeal": {"case_id", "text"}, "rule": {"case_id", "verb", "outcome", "vary", "reason", "request_hash"},
                       "amendments": set(), "amend_vote": {"amendment_id", "side", "to_hash", "reason"}}[tool]
            if set(a) - allowed:
                raise ValueError(f"unexpected arguments {sorted(set(a) - allowed)}")
            if tool in ("amendments", "amend_vote"):
                if self.constitution is None:
                    raise ValueError("no constitution is configured (OFFICE_GENERATIONS_DIR)")
                if tool == "amendments":       # open amendments this seat sits on (binding or advisory)
                    res = [x for x in self.constitution.amendments("open")
                           if any(_same_id(actor, m) for m in x["members"] + x["advisory"])]
                else:
                    res = self.constitution.vote(str(a.get("amendment_id")), actor, a.get("side"), a.get("to_hash"),
                                                 a.get("reason", ""), via="seat")
                    res = {k: res[k] for k in ("amendment_id", "status", "to_hash")}
            elif tool == "warrants":
                res = [{k: w[k] for k in ("warrant_id", "grantor", "scope", "caps", "not_before", "expires_at",
                                          "revocable", "issued_at", "note", "body_hash")}
                       for w in self.warrants(grantee=actor, live_only=True)]
            elif tool == "cases":
                self._court()
                res = [{k: r[k] for k in ("case_id", "kind", "stage", "parent_id", "status", "outcome", "tool",
                                          "target", "call_audit_id", "created_at", "deadline", "court",
                                          "absolute", "request_hash")}
                       for r in self.store.rows("cases", "actor = ?", (actor,), "created_at")]
            elif tool == "docket":
                res = self.docket(judge=actor)
            elif tool == "petition":
                res = self.petition(a.get("call_id"), actor, a.get("text"))
                res = {"case_id": res["case_id"], "status": res["status"]}
            elif tool == "appeal":
                res = self.appeal(str(a.get("case_id")), actor, a.get("text"))
                res = {"case_id": res["case_id"], "status": res["status"]}
            else:
                rh = a.get("request_hash")
                res = self.rule(str(a.get("case_id")), actor, a.get("verb"), a.get("outcome"), a.get("vary"),
                                a.get("reason", ""), via="seat", request_hash=rh if isinstance(rh, str) else None)
                res = {"case_id": res["case_id"], "status": res["status"], "outcome": res["outcome"]}
            return {"ok": True, "result": res}
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:  # noqa: BLE001 - fail closed, say only the class
            log.warning("office self-service fail-closed: %r", e)
            return {"ok": False, "error": f"fail-closed: {type(e).__name__}"}


def _same_id(a: str, b: str) -> bool:
    """Identity comparison for self-approval: ignore case, surrounding space and Unicode width forms."""
    norm = lambda s: unicodedata.normalize("NFKC", str(s)).strip().casefold()  # noqa: E731
    return norm(a) == norm(b)


def _emit(row: dict, audit_id) -> None:
    """One JSON line per audit row on stderr, for OTel/syslog (SPEC 3.5). Best effort."""
    try:
        sys.stderr.write(json.dumps({"audit_id": audit_id, **row}, ensure_ascii=False, default=str) + "\n")
    except Exception:  # noqa: BLE001
        pass
