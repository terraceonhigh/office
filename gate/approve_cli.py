"""office-gate: the approver's CLI on the gate host (SPEC 3.6). Stdlib only.

  office-gate list [--actor SEAT] [--status pending]
  office-gate show APPROVAL_ID
  office-gate approve APPROVAL_ID --as APPROVER [--ttl SECONDS]
  office-gate reject APPROVAL_ID --as APPROVER [--reason TEXT]

Warrants and courts (SPEC 3.7; need --bench / OFFICE_BENCH_FILE and --key / OFFICE_GATE_KEY_FILE):
  office-gate warrant issue --as PRINCIPAL --grantee SEAT (--tool GLOB ... | --scope-file TOML) [--args-json JSON]
                            [--strict-args] [--count-max N --window-s S] [--not-before EPOCH] [--expires-in S]
                            [--irrevocable] [--note TEXT]
  office-gate warrant list [--grantee SEAT] [--live] | show ID | revoke ID --as PRINCIPAL [--reason TEXT]
  office-gate adjudicate list [--as JUDGE] [--status open|all] | show CASE
  office-gate adjudicate rule CASE deny|leave|precedent|refer --as JUDGE [--outcome allow|deny] [--vary A,B]
                            [--hash REQUEST_HASH] [--cap-override] [--reason T]
                            (a trial ruling, or one member's vote on an appellate or supreme case; a vote to lift
                            an absolute deny must name the case's exact --hash)
  office-gate adjudicate withdraw CASE --as MEMBER [--reason T]          (withdraw your aye before it is used)
  office-gate adjudicate lifts [--all]                                    (lifts of absolute deny entries)
  office-gate adjudicate appeal CASE --as PRINCIPAL [--text TEXT]        (the office appeals a grant)
  office-gate adjudicate sovereign CASE deny|leave|precedent --as PRINCIPAL [--outcome] [--vary] [--reason]
  office-gate precedent list [--seat SEAT] [--all] | overrule ID --as PRINCIPAL [--reason T] | export [--min-count N]
  office-gate courts stats

--db / OFFICE_GATE_DB and --policies / OFFICE_POLICY_DIR name the store and policy directory.
Output is JSON. Exit 0 on success, 2 on a refused action (ValueError), 1 on any other error.
Never runs inside a seat: the policy dir and DB are not mounted there.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import tomllib
from pathlib import Path

from .bench import FileBench
from .core import Gate
from .policy import DirPolicySource
from .store import Store


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="office-gate", description="List and decide Office approvals.")
    p.add_argument("--db", default=os.environ.get("OFFICE_GATE_DB"), help="gate SQLite file (OFFICE_GATE_DB)")
    p.add_argument("--policies", default=os.environ.get("OFFICE_POLICY_DIR"),
                   help="policy directory (OFFICE_POLICY_DIR)")
    sub = p.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list", help="list approvals (default: pending)")
    ls.add_argument("--actor")
    ls.add_argument("--status", default="pending", help="pending|approved|rejected|consumed|expired|void|all")
    sh = sub.add_parser("show", help="show one approval")
    sh.add_argument("approval_id")
    ap = sub.add_parser("approve", help="approve a pending request")
    ap.add_argument("approval_id")
    ap.add_argument("--as", dest="approver", required=True, help="who is saying yes")
    ap.add_argument("--ttl", type=float, help="seconds the yes stays valid (default: policy approval_ttl_s)")
    rj = sub.add_parser("reject", help="reject a request")
    rj.add_argument("approval_id")
    rj.add_argument("--as", dest="approver", required=True)
    rj.add_argument("--reason", default="")
    p.add_argument("--bench", default=os.environ.get("OFFICE_BENCH_FILE"), help="bench TOML (OFFICE_BENCH_FILE)")
    p.add_argument("--key", default=os.environ.get("OFFICE_GATE_KEY_FILE"), help="gate HMAC key (OFFICE_GATE_KEY_FILE)")

    w = sub.add_parser("warrant", help="standing approvals").add_subparsers(dest="sub", required=True)
    wi = w.add_parser("issue")
    wi.add_argument("--as", dest="who", required=True)
    wi.add_argument("--grantee", required=True)
    wi.add_argument("--tool", action="append", default=[], help="'target.tool' glob (repeatable)")
    wi.add_argument("--scope-file", help="TOML with tools = [...], [args.*], strict_args (policy vocabulary)")
    wi.add_argument("--args-json", help="argument constraints as JSON, in the policy's vocabulary")
    wi.add_argument("--strict-args", action="store_true")
    wi.add_argument("--count-max", type=int)
    wi.add_argument("--window-s", type=float)
    wi.add_argument("--not-before", type=float)
    wi.add_argument("--expires-in", type=float, help="seconds from now")
    wi.add_argument("--irrevocable", action="store_true")
    wi.add_argument("--note", default="")
    wl = w.add_parser("list")
    wl.add_argument("--grantee")
    wl.add_argument("--live", action="store_true")
    w.add_parser("show").add_argument("id")
    wr = w.add_parser("revoke")
    wr.add_argument("id")
    wr.add_argument("--as", dest="who", required=True)
    wr.add_argument("--reason", default="")

    a = sub.add_parser("adjudicate", help="the court docket").add_subparsers(dest="sub", required=True)
    al = a.add_parser("list")
    al.add_argument("--as", dest="who")
    al.add_argument("--status", default="open")
    a.add_parser("show").add_argument("case")
    for name in ("rule", "sovereign"):
        r = a.add_parser(name)
        r.add_argument("case")
        r.add_argument("verb", choices=("deny", "leave", "precedent", "refer") if name == "rule"
                       else ("deny", "leave", "precedent"))
        if name == "rule":
            r.add_argument("--hash", dest="request_hash", help="the case's request_hash, as shown by adjudicate show")
            r.add_argument("--cap-override", action="store_true",
                           help="this aye also lifts the seat's caps for the one call (allow_cap_override)")
        r.add_argument("--as", dest="who", required=True)
        r.add_argument("--outcome", choices=("allow", "deny"))
        r.add_argument("--vary", default="", help="comma-separated argument names the precedent generalises over")
        r.add_argument("--reason", default="")
    aw = a.add_parser("withdraw")
    aw.add_argument("case")
    aw.add_argument("--as", dest="who", required=True)
    aw.add_argument("--reason", default="")
    a.add_parser("lifts").add_argument("--all", action="store_true")
    aa = a.add_parser("appeal")
    aa.add_argument("case")
    aa.add_argument("--as", dest="who", required=True)
    aa.add_argument("--text", default="")

    pr = sub.add_parser("precedent").add_subparsers(dest="sub", required=True)
    pl = pr.add_parser("list")
    pl.add_argument("--seat")
    pl.add_argument("--all", action="store_true")
    po = pr.add_parser("overrule")
    po.add_argument("id")
    po.add_argument("--as", dest="who", required=True)
    po.add_argument("--reason", default="")
    pe = pr.add_parser("export")
    pe.add_argument("--min-count", type=int, default=3)
    sub.add_parser("courts").add_subparsers(dest="sub", required=True).add_parser("stats")
    return p


def _court_cmd(args, gate, store):
    vary = [x for x in getattr(args, "vary", "").split(",") if x.strip()]
    if args.cmd == "warrant":
        if args.sub == "issue":
            scope = {"tools": list(args.tool)}
            if args.scope_file:
                scope = tomllib.loads(Path(args.scope_file).read_text(encoding="utf-8"))
                scope["tools"] = list(scope.get("tools", [])) + list(args.tool)
            if args.args_json:
                scope["args"] = json.loads(args.args_json)
            if args.strict_args:
                scope["strict_args"] = True
            caps = None
            if args.count_max is not None or args.window_s is not None:
                caps = {"count_max": args.count_max, "window_s": args.window_s}
            return gate.issue_warrant(args.who, args.grantee, scope, caps=caps, not_before=args.not_before,
                                      expires_at=None if args.expires_in is None else time.time() + args.expires_in,
                                      revocable=not args.irrevocable, note=args.note)
        if args.sub == "list":
            return gate.warrants(grantee=args.grantee, live_only=args.live)
        if args.sub == "show":
            out = [w for w in gate.warrants() if w["warrant_id"] == args.id]
            if not out:
                raise ValueError("no such warrant")
            return out[0]
        return gate.revoke_warrant(args.id, args.who, args.reason)
    if args.cmd == "adjudicate":
        if args.sub == "list":
            return gate.docket(judge=args.who, status=None if args.status == "all" else args.status)
        if args.sub == "show":
            out = gate.case(args.case)
            if out is None:
                raise ValueError("no such case")
            return out
        if args.sub == "rule":
            return gate.rule(args.case, args.who, args.verb, args.outcome, vary, args.reason, via="cli",
                             request_hash=args.request_hash, cap_override=args.cap_override)
        if args.sub == "withdraw":
            return gate.withdraw(args.case, args.who, args.reason)
        if args.sub == "lifts":
            return gate.lifts(status=None if args.all else "live")
        if args.sub == "sovereign":
            return gate.sovereign(args.case, args.who, args.verb, args.outcome, vary, args.reason)
        return gate.appeal(args.case, args.who, args.text)
    if args.cmd == "precedent":
        if args.sub == "list":
            where, params = ([] if args.all else ["status = 'live'"]), []
            if args.seat:
                where.append("actor = ?")
                params.append(args.seat)
            return [{**json.loads(r["body_json"]), "status": r["status"], "overruled_by": r["overruled_by"]}
                    for r in store.rows("precedents", " AND ".join(where), params, "created_at")]
        if args.sub == "overrule":
            return gate.overrule(args.id, args.who, args.reason)
        return gate.export_precedent(args.min_count)
    return gate.stats()


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    if not args.db:
        print("office-gate: --db or OFFICE_GATE_DB is required", file=sys.stderr)
        return 1
    try:
        store = Store(Path(args.db))
        if args.cmd == "list":
            status = None if args.status == "all" else args.status
            out = store.approvals(actor=args.actor, status=status)
        elif args.cmd == "show":
            out = store.approval(args.approval_id)
            if out is None:
                print("office-gate: no such approval", file=sys.stderr)
                return 2
        else:
            if not args.policies:
                print("office-gate: --policies or OFFICE_POLICY_DIR is required", file=sys.stderr)
                return 1
            bench = FileBench(args.bench, args.key) if args.bench and args.key else None
            gate = Gate(DirPolicySource(Path(args.policies)), store, bench=bench)
            if args.cmd in ("warrant", "adjudicate", "precedent", "courts"):
                out = _court_cmd(args, gate, store)
            elif args.cmd == "approve":
                out = gate.approve(args.approval_id, args.approver, ttl_s=args.ttl)
            elif args.cmd == "reject":
                out = gate.reject(args.approval_id, args.approver, reason=args.reason)
    except ValueError as e:
        print(f"office-gate: refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001
        print(f"office-gate: error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
