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
                 notify: Callable[[dict], None] | None = None):
        self.policies = policies
        self.store = store
        self.clock = clock
        self.notify = notify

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
        if rule is None or rule.mode == "deny":
            raise _Deny("tool not allowed")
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
        with self.store.transaction() as conn:
            verdict, reason, approval_id, approver = None, None, None, None
            # invariant 5: any policy change voids this seat's open approvals, whatever the tool's mode
            conn.execute(
                "UPDATE approvals SET status = 'void', reason = 'policy changed' WHERE actor = ? "
                "AND status IN ('pending','approved') AND policy_version != ?", (actor, v_))
            # 7.1 caps: allowed audit rows for this actor, any session, inside the window, plus this call
            for c in caps:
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
            audit_row = self._audit_row(req, now, actor, subject, approver, args_json, h, v_, verdict, reason,
                                        approval_id, cap_amount if verdict == "allow" else None)
            audit_id = self.store.append_audit(audit_row, conn=conn)
            view = self.store.approval(new_pending, conn=conn) if new_pending else None

        _emit(audit_row, audit_id)
        if view is not None:
            self._notify(view)
        return Decision(verdict, reason, h, v_, approval_id, audit_id)

    @staticmethod
    def _audit_row(req, now, actor, subject, approver, args_json, h, version, verdict, reason, approval_id,
                   cap_amount) -> dict:
        return {"ts": now, "actor": actor, "subject": subject, "approver": approver,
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
                if rule is not None and rule.mode in ("allow", "gate"):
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
            cur = conn.execute(
                "UPDATE approvals SET status = 'rejected', approver = ?, decided_at = ?, reason = ? "
                "WHERE approval_id = ? AND status IN ('pending','approved')",
                (approver.strip(), now, str(reason or ""), approval_id))
            if cur.rowcount != 1:
                raise ValueError("approval changed concurrently")
            return self.store.approval(approval_id, conn=conn)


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
